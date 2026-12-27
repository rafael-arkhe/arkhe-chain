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

#[tokio::test]
async fn relay_batch_claims_acks_and_releases_leases_on_partial_failure() {
    use arkhe_ask::events::{
        ClaimedOutboxEvent, EventPublisher, OutboxRelayBatchSqlExecutor,
        CLAIM_NEXT_PENDING_BATCH_SQL, MARK_PUBLISHED_BATCH_SQL, RELEASE_CLAIM_BATCH_SQL,
    };
    use std::collections::HashMap;

    // Contrato SQL: claim em lote preserva filtro saga_state = 'custody_committed' e FOR UPDATE SKIP LOCKED LIMIT $3,
    // enquanto ack e release vetorizam via ANY($1::text[]) com verificação de claim_token.
    assert!(CLAIM_NEXT_PENDING_BATCH_SQL.contains("saga_state = 'custody_committed'"));
    assert!(CLAIM_NEXT_PENDING_BATCH_SQL.contains("published_at IS NULL"));
    assert!(CLAIM_NEXT_PENDING_BATCH_SQL.contains("FOR UPDATE SKIP LOCKED"));
    assert!(CLAIM_NEXT_PENDING_BATCH_SQL.contains("LIMIT $3"));
    assert!(MARK_PUBLISHED_BATCH_SQL.contains("event_id = ANY($1::text[])"));
    assert!(MARK_PUBLISHED_BATCH_SQL.contains("claim_token = $2"));
    assert!(MARK_PUBLISHED_BATCH_SQL.contains("published_at IS NULL"));
    assert!(RELEASE_CLAIM_BATCH_SQL.contains("event_id = ANY($1::text[])"));
    assert!(RELEASE_CLAIM_BATCH_SQL.contains("claim_token = $2"));
    assert!(RELEASE_CLAIM_BATCH_SQL.contains("claimed_until = NULL"));

    #[derive(Default)]
    struct FakeRelayBatchExecutor {
        queue: Mutex<Vec<ClaimedOutboxEvent>>,
        claim_calls: AtomicUsize,
        ack_batches: Mutex<Vec<(String, Vec<String>)>>,
        release_batches: Mutex<Vec<(String, Vec<String>)>>,
    }

    #[async_trait]
    impl OutboxRelayBatchSqlExecutor for FakeRelayBatchExecutor {
        async fn claim_next_pending_batch(
            &self,
            sql: &'static str,
            _claim_token: &str,
            lease_ms: i64,
            max_batch_size: i64,
        ) -> Result<Vec<ClaimedOutboxEvent>, String> {
            assert_eq!(sql, CLAIM_NEXT_PENDING_BATCH_SQL);
            assert!(lease_ms >= 1);
            assert!(max_batch_size >= 1);
            self.claim_calls.fetch_add(1, Ordering::SeqCst);
            let mut q = self.queue.lock().unwrap();
            let take = (max_batch_size as usize).min(q.len());
            Ok(q.drain(..take).collect())
        }

        async fn mark_published_batch(
            &self,
            sql: &'static str,
            claim_token: &str,
            event_ids: &[String],
        ) -> Result<u64, String> {
            assert_eq!(sql, MARK_PUBLISHED_BATCH_SQL);
            self.ack_batches
                .lock()
                .unwrap()
                .push((claim_token.to_string(), event_ids.to_vec()));
            Ok(event_ids.len() as u64)
        }

        async fn release_claim_batch(
            &self,
            sql: &'static str,
            claim_token: &str,
            event_ids: &[String],
        ) -> Result<u64, String> {
            assert_eq!(sql, RELEASE_CLAIM_BATCH_SQL);
            self.release_batches
                .lock()
                .unwrap()
                .push((claim_token.to_string(), event_ids.to_vec()));
            Ok(event_ids.len() as u64)
        }
    }

    struct FailAtPublisher {
        fail_on_event_id: Option<String>,
        published: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl EventPublisher for FailAtPublisher {
        async fn publish(&self, event: &VerifiedEvent) -> Result<(), String> {
            if self.fail_on_event_id.as_deref() == Some(event.event_id.as_str()) {
                return Err(format!("falha simulada no broker para {}", event.event_id));
            }
            self.published.lock().unwrap().push(event.event_id.clone());
            Ok(())
        }
    }

    let make_claimed = |label: &[u8]| {
        let ev = make_event("tenant-batch", label);
        ClaimedOutboxEvent {
            event_id: ev.event_id.clone(),
            payload: serde_json::to_value(&ev).unwrap(),
            trace_context: serde_json::to_value(HashMap::<String, String>::new()).unwrap(),
        }
    };

    // 1. Caminho feliz: lote de 4 eventos => 1 claim, 4 publish em ordem, 1 ack em lote, 0 releases.
    let batch_ok = vec![
        make_claimed(b"batch-ok-0"),
        make_claimed(b"batch-ok-1"),
        make_claimed(b"batch-ok-2"),
        make_claimed(b"batch-ok-3"),
    ];
    let expected_ids: Vec<String> = batch_ok.iter().map(|c| c.event_id.clone()).collect();
    let executor_ok = FakeRelayBatchExecutor {
        queue: Mutex::new(batch_ok),
        ..Default::default()
    };
    let pub_ok = FailAtPublisher {
        fail_on_event_id: None,
        published: Mutex::new(Vec::new()),
    };

    let relayed = PgProofJournal::relay_batch_with_lease_with_executor(
        &executor_ok,
        &pub_ok,
        Duration::from_secs(30),
        64,
    )
    .await
    .expect("relay em lote sem falhas deve concluir com sucesso");

    assert_eq!(relayed, 4);
    assert_eq!(executor_ok.claim_calls.load(Ordering::SeqCst), 1);
    assert_eq!(*pub_ok.published.lock().unwrap(), expected_ids);
    let acks = executor_ok.ack_batches.lock().unwrap().clone();
    assert_eq!(
        acks.len(),
        1,
        "esperada exatamente 1 chamada mark_published_batch"
    );
    assert_eq!(acks[0].1, expected_ids);
    assert!(executor_ok.release_batches.lock().unwrap().is_empty());

    // 2. Falha parcial no 3º de 4 eventos: primeiros 2 confirmados em 1 ack, últimos 2 liberados em 1 release.
    let batch_partial = vec![
        make_claimed(b"batch-partial-0"),
        make_claimed(b"batch-partial-1"),
        make_claimed(b"batch-partial-2"),
        make_claimed(b"batch-partial-3"),
    ];
    let partial_ids: Vec<String> = batch_partial.iter().map(|c| c.event_id.clone()).collect();
    let executor_partial = FakeRelayBatchExecutor {
        queue: Mutex::new(batch_partial),
        ..Default::default()
    };
    let pub_partial = FailAtPublisher {
        fail_on_event_id: Some(partial_ids[2].clone()),
        published: Mutex::new(Vec::new()),
    };

    let err = PgProofJournal::relay_batch_with_lease_with_executor(
        &executor_partial,
        &pub_partial,
        Duration::from_secs(30),
        64,
    )
    .await
    .expect_err("falha parcial na publicação deve retornar erro");
    assert!(err.contains(&partial_ids[2]));
    assert_eq!(executor_partial.claim_calls.load(Ordering::SeqCst), 1);
    assert_eq!(*pub_partial.published.lock().unwrap(), partial_ids[..2]);
    let partial_acks = executor_partial.ack_batches.lock().unwrap().clone();
    assert_eq!(partial_acks.len(), 1);
    assert_eq!(partial_acks[0].1, partial_ids[..2]);
    let partial_releases = executor_partial.release_batches.lock().unwrap().clone();
    assert_eq!(partial_releases.len(), 1);
    assert_eq!(partial_releases[0].1, partial_ids[2..]);
    assert_eq!(
        partial_acks[0].0, partial_releases[0].0,
        "ack e release devem usar o mesmo claim_token do lote"
    );

    // 3. Falha total no 1º de 3 eventos: 0 acks, 1 release com todos os 3 leases.
    let batch_total = vec![
        make_claimed(b"batch-total-0"),
        make_claimed(b"batch-total-1"),
        make_claimed(b"batch-total-2"),
    ];
    let total_ids: Vec<String> = batch_total.iter().map(|c| c.event_id.clone()).collect();
    let executor_total = FakeRelayBatchExecutor {
        queue: Mutex::new(batch_total),
        ..Default::default()
    };
    let pub_total = FailAtPublisher {
        fail_on_event_id: Some(total_ids[0].clone()),
        published: Mutex::new(Vec::new()),
    };

    let err_total = PgProofJournal::relay_batch_with_lease_with_executor(
        &executor_total,
        &pub_total,
        Duration::from_secs(30),
        64,
    )
    .await
    .expect_err("falha total no 1º item deve retornar erro");
    assert!(err_total.contains(&total_ids[0]));
    assert!(executor_total.ack_batches.lock().unwrap().is_empty());
    let total_releases = executor_total.release_batches.lock().unwrap().clone();
    assert_eq!(total_releases.len(), 1);
    assert_eq!(total_releases[0].1, total_ids);

    // 4. Bordas: max_batch_size == 0 e fila vazia retornam Ok(0) sem ack/release.
    let executor_empty = FakeRelayBatchExecutor::default();
    let zero_limit = PgProofJournal::relay_batch_with_lease_with_executor(
        &executor_empty,
        &pub_ok,
        Duration::from_secs(30),
        0,
    )
    .await
    .unwrap();
    assert_eq!(zero_limit, 0);
    assert_eq!(executor_empty.claim_calls.load(Ordering::SeqCst), 0);

    let empty_res = PgProofJournal::relay_batch_with_lease_with_executor(
        &executor_empty,
        &pub_ok,
        Duration::from_secs(30),
        64,
    )
    .await
    .unwrap();
    assert_eq!(empty_res, 0);
    assert_eq!(executor_empty.claim_calls.load(Ordering::SeqCst), 1);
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

    // 1. Falha parcial no 2º item: 1º é publicado e marcado, 2º e 3º têm leases liberados imediatamente.
    let partial_pub = FailSecondPublisher {
        fail_id: ev_2.event_id.clone(),
        seen: Mutex::new(Vec::new()),
    };
    let err = journal
        .relay_batch_with_lease(&partial_pub, Duration::from_secs(60), 16)
        .await
        .expect_err("falha parcial deve retornar erro");
    assert!(err.contains("falha transitória"));
    assert_eq!(
        *partial_pub.seen.lock().unwrap(),
        vec![ev_1.event_id.clone()]
    );
    assert_eq!(journal.pending_outbox_count().await.unwrap(), 2);

    // 2. Próximo tick consegue reivindicar imediatamente os 2 eventos restantes sem aguardar expiração de 60s.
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
    let relayed = journal
        .relay_batch_with_lease(&ok_pub, Duration::from_secs(60), 16)
        .await
        .expect("reivindicação imediata após release_claim_batch deve concluir");
    assert_eq!(relayed, 2);
    assert_eq!(
        *ok_pub.seen.lock().unwrap(),
        vec![ev_2.event_id.clone(), ev_3.event_id.clone()]
    );
    assert_eq!(journal.pending_outbox_count().await.unwrap(), 0);

    cleanup_saga_fixture(&journal, admin, schema).await;
}
