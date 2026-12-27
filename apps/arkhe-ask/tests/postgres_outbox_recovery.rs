use arkhe_ask::events::{
    PgProofJournal, ProofJournal, SagaCompensationCycleOutcome, SagaCompensationReconciler,
    SagaCompensationStore, SagaCompensator, SagaState, VerifiedEvent,
    SAGA_COMPENSATION_PENDING_METRIC, SAGA_COMPENSATION_RETRIES_METRIC,
};
use arkhe_ask::pipeline::CitationProof;
use arkhe_core::Digest32;
use arkhe_custody::bundle::{CompensationTombstone, CustodyCompensateResponse, CustodySagaStatus};
use async_trait::async_trait;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::Duration;

static DDL_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn saga_fixture() -> (PgProofJournal, sqlx::PgPool, String) {
    let url = std::env::var("ARKHE_TEST_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("ARKHE_TEST_DATABASE_URL ou DATABASE_URL deve estar definida");
    let admin_url = std::env::var("ARKHE_ASK_ADMIN_DATABASE_URL").unwrap_or_else(|_| url.clone());
    let admin = sqlx::PgPool::connect(&admin_url).await.unwrap();
    let schema = format!("ask_saga_test_{}", uuid::Uuid::new_v4().simple());
    let path = format!("SET search_path TO {schema}, public");
    {
        let _ddl_guard = DDL_LOCK.lock().await;
        sqlx::query("CREATE EXTENSION IF NOT EXISTS vector")
            .execute(&admin)
            .await
            .unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE TABLE {schema}.chunks(id TEXT PRIMARY KEY,text TEXT NOT NULL,embedding vector(1536) NOT NULL)"
        )))
        .execute(&admin)
        .await
        .unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE TABLE {schema}._sqlx_migrations(version BIGINT PRIMARY KEY,description TEXT NOT NULL,installed_on TIMESTAMPTZ NOT NULL DEFAULT now(),success BOOLEAN NOT NULL,checksum BYTEA NOT NULL,execution_time BIGINT NOT NULL)"
        )))
        .execute(&admin)
        .await
        .unwrap();

        let admin_path = path.clone();
        let admin_scoped = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .after_connect(move |conn, _| {
                let admin_path = admin_path.clone();
                Box::pin(async move {
                    sqlx::query(sqlx::AssertSqlSafe(admin_path))
                        .execute(conn)
                        .await?;
                    Ok(())
                })
            })
            .connect(&admin_url)
            .await
            .unwrap();
        sqlx::migrate!("./migrations")
            .run(&admin_scoped)
            .await
            .unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "GRANT USAGE ON SCHEMA {schema} TO arkhe_ask_app, arkhe_ask_relay, arkhe_ask_custody_worker, arkhe_ask_quarantine_worker"
        )))
        .execute(&admin_scoped)
        .await
        .unwrap();
        admin_scoped.close().await;
    }

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .after_connect(move |conn, _| {
            let path = path.clone();
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(path)).execute(conn).await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .unwrap();
    (PgProofJournal::connect(pool).await.unwrap(), admin, schema)
}

async fn cleanup_saga_fixture(journal: &PgProofJournal, admin: sqlx::PgPool, schema: String) {
    journal.pool().close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
}

fn make_event(tenant_id: &str, label: &[u8]) -> VerifiedEvent {
    VerifiedEvent::deterministic(CitationProof {
        tenant_id: tenant_id.to_string(),
        evidence_ids: vec![format!("ev-{}", String::from_utf8_lossy(label))],
        record_digest: Digest32::blake3(b"AKG:SAGA_TEST\0", label),
    })
}

async fn read_saga_state(journal: &PgProofJournal, tenant_id: &str, event_id: &str) -> String {
    let mut tx = journal.pool().begin().await.unwrap();
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(tenant_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    let (state,): (String,) =
        sqlx::query_as("SELECT saga_state FROM ask_verified_outbox WHERE event_id = $1")
            .bind(event_id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    tx.commit().await.unwrap();
    state
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn relay_skips_pending_and_compensated_saga_rows() {
    let (journal, admin, schema) = saga_fixture().await;

    let ev_pending = make_event("tenant-saga", b"pending-custody-row");
    let ev_comp_req = make_event("tenant-saga", b"compensation-required-row");
    let ev_compensated = make_event("tenant-saga", b"compensated-row");
    let ev_committed = make_event("tenant-saga", b"custody-committed-row");

    // Inserir primeiro os estados NÃO elegíveis para garantir que a ordenação por
    // created_at/event_id os colocaria à frente caso o filtro `AND saga_state = 'custody_committed'`
    // fosse removido.
    journal
        .enqueue_with_receipt_saga(&ev_pending, "saga-pending", SagaState::PendingCustody)
        .await
        .unwrap();
    journal
        .enqueue_with_receipt_saga(
            &ev_comp_req,
            "saga-comp-req",
            SagaState::CompensationRequired,
        )
        .await
        .unwrap();
    journal
        .enqueue_with_receipt_saga(&ev_compensated, "saga-compensated", SagaState::Compensated)
        .await
        .unwrap();
    journal
        .enqueue_with_receipt_saga(&ev_committed, "saga-committed", SagaState::CustodyCommitted)
        .await
        .unwrap();

    assert_eq!(
        journal.pending_outbox_count().await.unwrap(),
        1,
        "apenas a linha em custody_committed deve contar como elegível para relay"
    );

    let claimed = journal
        .claim_next_pending("relay-token-1", Duration::from_secs(30))
        .await
        .unwrap()
        .expect("a linha em custody_committed deve ser reivindicada");
    assert_eq!(
        claimed.event_id, ev_committed.event_id,
        "claim_next_pending deve reivindicar SOMENTE a linha em custody_committed"
    );

    let second = journal
        .claim_next_pending("relay-token-2", Duration::from_secs(30))
        .await
        .unwrap();
    assert!(
        second.is_none(),
        "linhas em pending_custody, compensation_required e compensated nunca devem ser reivindicadas para publicação no Kafka"
    );

    cleanup_saga_fixture(&journal, admin, schema).await;
}

struct ToggleableCompensator {
    available: AtomicBool,
    calls: AtomicUsize,
    recorded_keys: Mutex<Vec<(String, String, String)>>,
}

#[async_trait]
impl SagaCompensator for ToggleableCompensator {
    async fn compensate(
        &self,
        tenant_id: &str,
        saga_id: &str,
        custody_receipt_id: &str,
        stage: &str,
        reason: &str,
    ) -> Result<CustodyCompensateResponse, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.recorded_keys.lock().unwrap().push((
            tenant_id.to_string(),
            saga_id.to_string(),
            custody_receipt_id.to_string(),
        ));
        if !self.available.load(Ordering::SeqCst) {
            return Err("arkhe-custody indisponível (simulação de outage)".into());
        }
        Ok(CustodyCompensateResponse {
            receipt_id: custody_receipt_id.to_string(),
            saga_id: saga_id.to_string(),
            saga_status: CustodySagaStatus::Compensated,
            already_compensated: false,
            tombstone: CompensationTombstone {
                saga_id: saga_id.to_string(),
                receipt_id: custody_receipt_id.to_string(),
                stage: stage.to_string(),
                reason: reason.to_string(),
                recorded_at_unix: 1_700_000_000,
                tombstone_digest_hex: "00".repeat(32),
                kms_key_id: "kms-test-key".to_string(),
                kms_signature_b64: "AAAA".to_string(),
            },
        })
    }
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn reconciler_recovers_compensation_required_after_custody_outage() {
    let (journal, admin, schema) = saga_fixture().await;
    let journal = Arc::new(journal);

    let ev = make_event("tenant-saga", b"outage-compensation-row");
    let saga_id = "ab".repeat(32);
    let receipt_id = "custody-rcpt-outage-1";

    journal
        .enqueue_with_receipt_saga(&ev, &saga_id, SagaState::PendingCustody)
        .await
        .unwrap();
    journal
        .record_saga_transition(
            "tenant-saga",
            &ev.event_id,
            &saga_id,
            SagaState::CompensationRequired,
            Some(receipt_id),
            Some("outbox_commit_update_failed"),
        )
        .await
        .unwrap();

    assert_eq!(journal.pending_saga_compensation_count().await.unwrap(), 1);

    let compensator = Arc::new(ToggleableCompensator {
        available: AtomicBool::new(false),
        calls: AtomicUsize::new(0),
        recorded_keys: Mutex::new(Vec::new()),
    });
    let reconciler = SagaCompensationReconciler::new(
        Arc::clone(&journal) as Arc<dyn SagaCompensationStore>,
        Arc::clone(&compensator) as Arc<dyn SagaCompensator>,
    );

    // Ciclo 1: arkhe-custody fora do ar -> mantém compensation_required com backoff curto.
    let outcome_1 = reconciler
        .reconcile_once(Duration::from_secs(5), Duration::from_millis(25))
        .await
        .unwrap();
    assert_eq!(outcome_1, SagaCompensationCycleOutcome::RetryScheduled);
    assert_eq!(
        read_saga_state(&journal, "tenant-saga", &ev.event_id).await,
        "compensation_required"
    );
    assert!(
        journal
            .claim_next_pending("relay-during-outage", Duration::from_secs(5))
            .await
            .unwrap()
            .is_none(),
        "linha em compensation_required nunca pode ser reivindicada pelo relay Kafka"
    );

    // Recupera arkhe-custody e aguarda expiração do backoff.
    compensator.available.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Ciclo 2: reconciliador re-tenta com o mesmo saga_id e promove para compensated.
    let outcome_2 = reconciler
        .reconcile_once(Duration::from_secs(5), Duration::from_millis(25))
        .await
        .unwrap();
    assert_eq!(outcome_2, SagaCompensationCycleOutcome::Reconciled);
    assert_eq!(
        read_saga_state(&journal, "tenant-saga", &ev.event_id).await,
        "compensated"
    );
    assert_eq!(journal.pending_saga_compensation_count().await.unwrap(), 0);
    assert!(
        journal
            .claim_next_pending("relay-after-compensated", Duration::from_secs(5))
            .await
            .unwrap()
            .is_none(),
        "linha promovida para compensated deve continuar bloqueada no claim_next_pending"
    );

    let keys = compensator.recorded_keys.lock().unwrap().clone();
    assert_eq!(
        keys.len(),
        2,
        "esperadas 2 tentativas (falha + recuperação)"
    );
    assert_eq!(
        keys[0], keys[1],
        "reconciliador deve re-tentar custody.compensate com exatamente a mesma idempotency_key (saga_id)"
    );
    assert_eq!(keys[0].1, saga_id);
    assert_eq!(keys[0].2, receipt_id);

    let rendered = arkhe_observability::render_metrics();
    assert!(
        rendered.contains(SAGA_COMPENSATION_RETRIES_METRIC),
        "métrica {SAGA_COMPENSATION_RETRIES_METRIC} ausente:\n{rendered}"
    );
    assert!(
        rendered.contains(SAGA_COMPENSATION_PENDING_METRIC),
        "métrica {SAGA_COMPENSATION_PENDING_METRIC} ausente:\n{rendered}"
    );

    cleanup_saga_fixture(&journal, admin, schema).await;
}

mod batch_outbox_relay_tests {
    use super::*;
    use arkhe_ask::events::{
        publish_events_batched_by_partition, relay_batch_with_lease, select_partition_id,
        BatchPublishResult, ClaimedOutboxEvent, EventPublisher, OutboxRelayStore,
        PartitionProduceClient, CLAIM_OUTBOX_BATCH_SQL, DEFAULT_KAFKA_PUBLISH_BATCH_CONCURRENCY,
        MARK_OUTBOX_PUBLISHED_BATCH_SQL, RELEASE_OUTBOX_CLAIM_BATCH_SQL,
    };
    use rskafka::{client::partition::Compression, record::Record};
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::time::Instant;

    struct InMemoryOutboxRow {
        event_id: String,
        payload: serde_json::Value,
        trace_context: serde_json::Value,
        published_at: Option<Instant>,
        claim_token: Option<String>,
        claimed_until: Option<Instant>,
    }

    struct InMemoryOutboxStore {
        rows: Mutex<Vec<InMemoryOutboxRow>>,
        claim_tx_count: AtomicUsize,
        ack_tx_count: AtomicUsize,
        release_tx_count: AtomicUsize,
        open_tx_count: AtomicUsize,
    }

    impl InMemoryOutboxStore {
        fn new(events: &[VerifiedEvent]) -> Self {
            let rows = events
                .iter()
                .map(|ev| InMemoryOutboxRow {
                    event_id: ev.event_id.clone(),
                    payload: serde_json::to_value(ev).unwrap(),
                    trace_context: serde_json::json!({}),
                    published_at: None,
                    claim_token: None,
                    claimed_until: None,
                })
                .collect();
            Self {
                rows: Mutex::new(rows),
                claim_tx_count: AtomicUsize::new(0),
                ack_tx_count: AtomicUsize::new(0),
                release_tx_count: AtomicUsize::new(0),
                open_tx_count: AtomicUsize::new(0),
            }
        }

        fn published_ids(&self) -> HashSet<String> {
            self.rows
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.published_at.is_some())
                .map(|r| r.event_id.clone())
                .collect()
        }

        fn leased_ids(&self) -> HashSet<String> {
            self.rows
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.published_at.is_none() && r.claim_token.is_some())
                .map(|r| r.event_id.clone())
                .collect()
        }

        fn total_tx_count(&self) -> usize {
            self.claim_tx_count.load(Ordering::SeqCst)
                + self.ack_tx_count.load(Ordering::SeqCst)
                + self.release_tx_count.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl OutboxRelayStore for InMemoryOutboxStore {
        async fn claim_next_pending_batch(
            &self,
            claim_token: &str,
            lease_duration: Duration,
            limit: usize,
        ) -> Result<Vec<ClaimedOutboxEvent>, String> {
            self.open_tx_count.fetch_add(1, Ordering::SeqCst);
            self.claim_tx_count.fetch_add(1, Ordering::SeqCst);
            let now = Instant::now();
            let mut rows = self.rows.lock().unwrap();
            let mut claimed = Vec::new();
            for row in rows.iter_mut() {
                if claimed.len() >= limit {
                    break;
                }
                let lease_expired = row.claimed_until.map(|until| until <= now).unwrap_or(true);
                if row.published_at.is_none() && lease_expired {
                    row.claim_token = Some(claim_token.to_string());
                    row.claimed_until = Some(now + lease_duration);
                    claimed.push(ClaimedOutboxEvent {
                        event_id: row.event_id.clone(),
                        payload: row.payload.clone(),
                        trace_context: row.trace_context.clone(),
                    });
                }
            }
            self.open_tx_count.fetch_sub(1, Ordering::SeqCst);
            Ok(claimed)
        }

        async fn mark_published_batch(
            &self,
            event_ids: &[String],
            claim_token: &str,
        ) -> Result<u64, String> {
            self.open_tx_count.fetch_add(1, Ordering::SeqCst);
            self.ack_tx_count.fetch_add(1, Ordering::SeqCst);
            let targets: HashSet<&str> = event_ids.iter().map(String::as_str).collect();
            let now = Instant::now();
            let mut rows = self.rows.lock().unwrap();
            let mut updated = 0u64;
            for row in rows.iter_mut() {
                if targets.contains(row.event_id.as_str())
                    && row.claim_token.as_deref() == Some(claim_token)
                    && row.published_at.is_none()
                {
                    row.published_at = Some(now);
                    row.claim_token = None;
                    row.claimed_until = None;
                    updated += 1;
                }
            }
            self.open_tx_count.fetch_sub(1, Ordering::SeqCst);
            Ok(updated)
        }

        async fn release_claim_batch(
            &self,
            event_ids: &[String],
            claim_token: &str,
        ) -> Result<u64, String> {
            self.open_tx_count.fetch_add(1, Ordering::SeqCst);
            self.release_tx_count.fetch_add(1, Ordering::SeqCst);
            let targets: HashSet<&str> = event_ids.iter().map(String::as_str).collect();
            let mut rows = self.rows.lock().unwrap();
            let mut updated = 0u64;
            for row in rows.iter_mut() {
                if targets.contains(row.event_id.as_str())
                    && row.claim_token.as_deref() == Some(claim_token)
                    && row.published_at.is_none()
                {
                    row.claim_token = None;
                    row.claimed_until = None;
                    updated += 1;
                }
            }
            self.open_tx_count.fetch_sub(1, Ordering::SeqCst);
            Ok(updated)
        }
    }

    struct MockPartitionProducer {
        partition_id: i32,
        fail: AtomicBool,
        produce_calls: AtomicUsize,
        delivered_event_ids: Mutex<Vec<String>>,
        delay: Duration,
    }

    impl MockPartitionProducer {
        fn new(partition_id: i32) -> Self {
            Self {
                partition_id,
                fail: AtomicBool::new(false),
                produce_calls: AtomicUsize::new(0),
                delivered_event_ids: Mutex::new(Vec::new()),
                delay: Duration::ZERO,
            }
        }
    }

    #[async_trait]
    impl PartitionProduceClient for MockPartitionProducer {
        async fn produce_batch(
            &self,
            records: Vec<Record>,
            _compression: Compression,
        ) -> Result<Vec<i64>, String> {
            self.produce_calls.fetch_add(1, Ordering::SeqCst);
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            if self.fail.load(Ordering::SeqCst) {
                return Err(format!("falha simulada na partição {}", self.partition_id));
            }
            let mut delivered = self.delivered_event_ids.lock().unwrap();
            let mut offsets = Vec::with_capacity(records.len());
            for record in records {
                let id = String::from_utf8(record.key.unwrap_or_default()).unwrap();
                offsets.push(delivered.len() as i64);
                delivered.push(id);
            }
            Ok(offsets)
        }
    }

    struct MockBatchKafkaPublisher {
        partitions: BTreeMap<i32, Arc<MockPartitionProducer>>,
        partition_ids: Vec<i32>,
        store_tx_observer: Option<Arc<InMemoryOutboxStore>>,
        observed_open_txs: AtomicUsize,
    }

    impl MockBatchKafkaPublisher {
        fn new(num_partitions: i32, store: Option<Arc<InMemoryOutboxStore>>) -> Self {
            let mut partitions = BTreeMap::new();
            let mut partition_ids = Vec::new();
            for pid in 0..num_partitions {
                partitions.insert(pid, Arc::new(MockPartitionProducer::new(pid)));
                partition_ids.push(pid);
            }
            Self {
                partitions,
                partition_ids,
                store_tx_observer: store,
                observed_open_txs: AtomicUsize::new(0),
            }
        }

        fn route(&self, event: &VerifiedEvent) -> i32 {
            select_partition_id(&self.partition_ids, &event.proof.tenant_id).unwrap()
        }
    }

    #[async_trait]
    impl EventPublisher for MockBatchKafkaPublisher {
        async fn publish(&self, _event: &VerifiedEvent) -> Result<(), String> {
            Err("caminho unitário publish() não deve ser chamado pelo relay em lote".into())
        }

        async fn publish_batch(
            &self,
            events: &[VerifiedEvent],
        ) -> Result<BatchPublishResult, String> {
            if let Some(ref store) = self.store_tx_observer {
                self.observed_open_txs
                    .fetch_add(store.open_tx_count.load(Ordering::SeqCst), Ordering::SeqCst);
            }
            let pids = self.partition_ids.clone();
            publish_events_batched_by_partition(
                events,
                &self.partitions,
                move |ev| select_partition_id(&pids, &ev.proof.tenant_id).unwrap(),
                Duration::from_secs(5),
                DEFAULT_KAFKA_PUBLISH_BATCH_CONCURRENCY,
            )
            .await
        }
    }

    fn build_64_events_across_tenants() -> Vec<VerifiedEvent> {
        let tenants = [
            "tenant-alpha",
            "tenant-beta",
            "tenant-gamma",
            "tenant-delta",
            "tenant-epsilon",
            "tenant-zeta",
            "tenant-eta",
            "tenant-theta",
        ];
        (0..64usize)
            .map(|i| {
                let tenant = tenants[i % tenants.len()];
                make_event(tenant, format!("batch-event-{i:03}").as_bytes())
            })
            .collect()
    }

    #[test]
    fn batch_outbox_sql_contracts_use_skip_locked_limit_and_any_predicates() {
        assert!(CLAIM_OUTBOX_BATCH_SQL.contains("FOR UPDATE SKIP LOCKED"));
        assert!(CLAIM_OUTBOX_BATCH_SQL.contains("LIMIT $3"));
        assert!(CLAIM_OUTBOX_BATCH_SQL.contains("saga_state = 'custody_committed'"));
        assert!(CLAIM_OUTBOX_BATCH_SQL.contains("ORDER BY created_at ASC, event_id ASC"));
        assert!(MARK_OUTBOX_PUBLISHED_BATCH_SQL.contains("event_id = ANY($1)"));
        assert!(MARK_OUTBOX_PUBLISHED_BATCH_SQL.contains("claim_token = $2"));
        assert!(RELEASE_OUTBOX_CLAIM_BATCH_SQL.contains("event_id = ANY($1)"));
        assert!(RELEASE_OUTBOX_CLAIM_BATCH_SQL.contains("claim_token = $2"));
    }

    #[tokio::test]
    async fn relay_batch_publishes_64_events_preserving_fifo_order_per_partition_in_o1_txs() {
        let events = build_64_events_across_tenants();
        let store = Arc::new(InMemoryOutboxStore::new(&events));
        let publisher = MockBatchKafkaPublisher::new(4, Some(Arc::clone(&store)));

        let mut expected_per_partition: HashMap<i32, Vec<String>> = HashMap::new();
        for ev in &events {
            let pid = publisher.route(ev);
            expected_per_partition
                .entry(pid)
                .or_default()
                .push(ev.event_id.clone());
        }
        assert!(
            expected_per_partition.len() >= 2,
            "eventos de teste devem distribuir em múltiplas partições"
        );

        let outcome = relay_batch_with_lease(
            store.as_ref(),
            &publisher,
            "worker-batch-1",
            Duration::from_secs(30),
            64,
        )
        .await
        .expect("relay_batch_with_lease deve publicar o lote completo");

        assert_eq!(outcome.claimed_count, 64);
        assert_eq!(outcome.published_event_ids.len(), 64);
        assert_eq!(outcome.acked_count, 64);
        assert!(outcome.released_event_ids.is_empty());
        assert!(outcome.publish_errors.is_empty());

        assert_eq!(store.claim_tx_count.load(Ordering::SeqCst), 1);
        assert_eq!(store.ack_tx_count.load(Ordering::SeqCst), 1);
        assert_eq!(store.release_tx_count.load(Ordering::SeqCst), 0);
        assert_eq!(store.total_tx_count(), 2);
        assert_eq!(
            publisher.observed_open_txs.load(Ordering::SeqCst),
            0,
            "zero transações SQL abertas durante I/O Kafka"
        );

        let mut total_rpcs = 0usize;
        for (pid, expected_ids) in &expected_per_partition {
            let prod = &publisher.partitions[pid];
            assert_eq!(
                prod.produce_calls.load(Ordering::SeqCst),
                1,
                "partição {pid} deve receber exatamente 1 RPC produce em lote"
            );
            total_rpcs += prod.produce_calls.load(Ordering::SeqCst);
            let actual_ids = prod.delivered_event_ids.lock().unwrap().clone();
            assert_eq!(
                &actual_ids, expected_ids,
                "ordem FIFO intra-partição violada na partição {pid}"
            );
        }
        assert!(total_rpcs <= 4);
    }

    #[tokio::test]
    async fn relay_batch_releases_lease_only_for_failed_partition_and_retries_without_duplication()
    {
        let events = build_64_events_across_tenants();
        let store = Arc::new(InMemoryOutboxStore::new(&events));
        let publisher = MockBatchKafkaPublisher::new(4, Some(Arc::clone(&store)));

        let mut per_partition: HashMap<i32, Vec<String>> = HashMap::new();
        for ev in &events {
            per_partition
                .entry(publisher.route(ev))
                .or_default()
                .push(ev.event_id.clone());
        }
        let failing_pid = *per_partition.keys().next().unwrap();
        let failed_expected: HashSet<String> =
            per_partition[&failing_pid].iter().cloned().collect();
        let succeeded_expected: HashSet<String> = events
            .iter()
            .filter(|ev| !failed_expected.contains(&ev.event_id))
            .map(|ev| ev.event_id.clone())
            .collect();

        publisher.partitions[&failing_pid]
            .fail
            .store(true, Ordering::SeqCst);

        let outcome_1 = relay_batch_with_lease(
            store.as_ref(),
            &publisher,
            "worker-partial-1",
            Duration::from_secs(30),
            64,
        )
        .await
        .expect("falha parcial de partição deve retornar resultado estruturado");

        assert_eq!(outcome_1.claimed_count, 64);
        assert_eq!(
            outcome_1
                .published_event_ids
                .iter()
                .cloned()
                .collect::<HashSet<_>>(),
            succeeded_expected,
            "apenas eventos das partições saudáveis devem ser confirmados"
        );
        assert_eq!(
            outcome_1
                .released_event_ids
                .iter()
                .cloned()
                .collect::<HashSet<_>>(),
            failed_expected,
            "apenas eventos da partição falha devem ter o lease liberado"
        );
        assert_eq!(outcome_1.acked_count, succeeded_expected.len() as u64);
        assert_eq!(store.published_ids(), succeeded_expected);
        assert!(
            store.leased_ids().is_empty(),
            "nenhum evento da partição falha deve permanecer preso sob lease"
        );
        assert_eq!(store.total_tx_count(), 3);

        publisher.partitions[&failing_pid]
            .fail
            .store(false, Ordering::SeqCst);

        let outcome_2 = relay_batch_with_lease(
            store.as_ref(),
            &publisher,
            "worker-partial-2",
            Duration::from_secs(30),
            64,
        )
        .await
        .expect("re-tentativa após recuperação da partição deve suceder");

        assert_eq!(outcome_2.claimed_count, failed_expected.len());
        assert_eq!(
            outcome_2
                .published_event_ids
                .iter()
                .cloned()
                .collect::<HashSet<_>>(),
            failed_expected
        );
        assert!(outcome_2.released_event_ids.is_empty());
        assert_eq!(store.published_ids().len(), 64);

        for (&pid, expected_ids) in &per_partition {
            let actual_ids = publisher.partitions[&pid]
                .delivered_event_ids
                .lock()
                .unwrap()
                .clone();
            assert_eq!(
                &actual_ids, expected_ids,
                "partição {pid} não pode receber duplicatas nem perder ordem FIFO"
            );
        }
    }

    #[tokio::test]
    async fn relay_batch_prevents_duplicate_ack_and_republish_when_lease_expires() {
        let events = build_64_events_across_tenants();
        let store = Arc::new(InMemoryOutboxStore::new(&events));

        let mut slow_parts = BTreeMap::new();
        let mut pids = Vec::new();
        for pid in 0..4 {
            let mut p = MockPartitionProducer::new(pid);
            p.delay = Duration::from_millis(80);
            slow_parts.insert(pid, Arc::new(p));
            pids.push(pid);
        }
        let worker_a_pub = MockBatchKafkaPublisher {
            partitions: slow_parts,
            partition_ids: pids,
            store_tx_observer: None,
            observed_open_txs: AtomicUsize::new(0),
        };
        let worker_b_pub = MockBatchKafkaPublisher::new(4, None);

        let store_a = Arc::clone(&store);
        let task_a = tokio::spawn(async move {
            relay_batch_with_lease(
                store_a.as_ref(),
                &worker_a_pub,
                "worker-stale-a",
                Duration::from_millis(25),
                64,
            )
            .await
        });

        tokio::time::sleep(Duration::from_millis(45)).await;

        let outcome_b = relay_batch_with_lease(
            store.as_ref(),
            &worker_b_pub,
            "worker-fresh-b",
            Duration::from_secs(30),
            64,
        )
        .await
        .expect("worker B deve reivindicar e confirmar lote após expiração do lease");
        assert_eq!(outcome_b.claimed_count, 64);
        assert_eq!(outcome_b.acked_count, 64);

        let outcome_a = task_a
            .await
            .unwrap()
            .expect("worker A atrasado não deve falhar nem corromper estado");
        assert_eq!(
            outcome_a.acked_count, 0,
            "worker A com claim_token expirado não deve sobrescrever ack de worker B"
        );

        let worker_c_pub = MockBatchKafkaPublisher::new(4, None);
        let outcome_c = relay_batch_with_lease(
            store.as_ref(),
            &worker_c_pub,
            "worker-c",
            Duration::from_secs(30),
            64,
        )
        .await
        .unwrap();
        assert_eq!(outcome_c.claimed_count, 0);
        assert!(outcome_c.published_event_ids.is_empty());
        for prod in worker_c_pub.partitions.values() {
            assert_eq!(prod.produce_calls.load(Ordering::SeqCst), 0);
        }
    }
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn relay_batch_claims_acks_and_releases_leases_in_postgres() {
    use arkhe_ask::events::EventPublisher;

    let (journal, admin, schema) = saga_fixture().await;

    let ev_pending = make_event("tenant-batch-pg", b"pg-pending-skip");
    let ev_1 = make_event("tenant-batch-pg", b"pg-committed-1");
    let ev_2 = make_event("tenant-batch-pg", b"pg-committed-2");
    let ev_3 = make_event("tenant-batch-pg", b"pg-committed-3");

    journal
        .enqueue_with_receipt_saga(&ev_pending, "saga-pg-pending", SagaState::PendingCustody)
        .await
        .unwrap();
    for (idx, ev) in [&ev_1, &ev_2, &ev_3].into_iter().enumerate() {
        journal
            .enqueue_with_receipt_saga(
                ev,
                &format!("saga-pg-committed-{idx}"),
                SagaState::CustodyCommitted,
            )
            .await
            .unwrap();
    }

    struct FailSecondPublisher {
        fail_id: String,
        seen: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl EventPublisher for FailSecondPublisher {
        async fn publish(&self, event: &VerifiedEvent) -> Result<(), String> {
            if event.event_id == self.fail_id {
                return Err("falha transitória simulada no segundo item".into());
            }
            self.seen.lock().unwrap().push(event.event_id.clone());
            Ok(())
        }
    }

    // 1. Falha parcial no 2º item: 1º e 3º são publicados e confirmados; apenas o 2º tem o lease liberado imediatamente.
    let partial_pub = FailSecondPublisher {
        fail_id: ev_2.event_id.clone(),
        seen: Mutex::new(Vec::new()),
    };
    let partial_outcome = journal
        .relay_batch_with_lease(
            &partial_pub,
            "live-partial-token",
            Duration::from_secs(60),
            16,
        )
        .await
        .expect("falha parcial deve retornar OutboxBatchOutcome estruturado");
    assert_eq!(partial_outcome.claimed_count, 3);
    assert_eq!(partial_outcome.acked_count, 2);
    assert_eq!(
        partial_outcome.published_event_ids,
        vec![ev_1.event_id.clone(), ev_3.event_id.clone()]
    );
    assert_eq!(
        partial_outcome.released_event_ids,
        vec![ev_2.event_id.clone()]
    );
    assert_eq!(partial_outcome.publish_errors.len(), 1);
    assert!(partial_outcome.publish_errors[0]
        .error
        .contains("falha transitória"));
    assert_eq!(
        *partial_pub.seen.lock().unwrap(),
        vec![ev_1.event_id.clone(), ev_3.event_id.clone()]
    );
    assert_eq!(journal.pending_outbox_count().await.unwrap(), 1);

    // 2. Próximo tick consegue reivindicar imediatamente o evento falho sem aguardar expiração de 60s.
    struct OkPublisher {
        seen: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl EventPublisher for OkPublisher {
        async fn publish(&self, event: &VerifiedEvent) -> Result<(), String> {
            self.seen.lock().unwrap().push(event.event_id.clone());
            Ok(())
        }
    }

    let ok_pub = OkPublisher {
        seen: Mutex::new(Vec::new()),
    };
    let retry_outcome = journal
        .relay_batch_with_lease(&ok_pub, "live-retry-token", Duration::from_secs(60), 16)
        .await
        .expect("reivindicação imediata após release_claim_batch deve concluir");
    assert_eq!(retry_outcome.claimed_count, 1);
    assert_eq!(retry_outcome.acked_count, 1);
    assert!(retry_outcome.publish_errors.is_empty());
    assert_eq!(*ok_pub.seen.lock().unwrap(), vec![ev_2.event_id.clone()]);
    assert_eq!(journal.pending_outbox_count().await.unwrap(), 0);

    cleanup_saga_fixture(&journal, admin, schema).await;
}
