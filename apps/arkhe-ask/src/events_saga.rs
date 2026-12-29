//! Adaptadores de compensação Saga, DLQ e barramento `KafkaBus` para `arkhe-ask`.

use crate::events::{
    record_saga_compensation_pending, record_saga_compensation_retry, BatchPublishFailure,
    BatchPublishResult, EventPublisher, OutboxBatchOutcome, OutboxRelayStore, PgProofJournal,
    SagaCompensationCandidate, SagaCompensationCycleOutcome, SagaCompensationStore,
    SagaCompensator, SagaReconcilerConfig, VerifiedEvent,
};
use async_trait::async_trait;
use rskafka::{
    client::{
        partition::{Compression, PartitionClient, UnknownTopicHandling},
        ClientBuilder,
    },
    record::Record,
};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::Duration,
};
use tracing::Instrument;

#[async_trait]
impl SagaCompensationStore for PgProofJournal {
    async fn claim_next_compensation_required(
        &self,
        claim_token: &str,
        lease_duration: Duration,
    ) -> Result<Option<SagaCompensationCandidate>, String> {
        let lease_ms = lease_duration.as_millis().clamp(1, i64::MAX as u128) as i64;
        let mut tx = self.pool.begin_relay().await?;
        let row: Option<(String, String, String, Option<String>, String)> = sqlx::query_as(
            "WITH candidate AS ( \
                 SELECT event_id \
                 FROM ask_verified_outbox \
                 WHERE saga_state = 'compensation_required' \
                   AND (claimed_until IS NULL OR claimed_until <= now()) \
                 ORDER BY created_at, event_id \
                 FOR UPDATE SKIP LOCKED \
                 LIMIT 1 \
             ) \
             UPDATE ask_verified_outbox o \
             SET claimed_until = now() + ($2::bigint * interval '1 millisecond'), \
                 claim_token = $1 \
             FROM candidate c \
             WHERE o.event_id = c.event_id \
             RETURNING o.event_id, \
                       o.tenant_id, \
                       COALESCE(o.saga_id, o.event_id), \
                       o.custody_receipt_id, \
                       COALESCE(o.compensation_reason, 'compensation_required')",
        )
        .bind(claim_token)
        .bind(lease_ms)
        .fetch_optional(tx.conn())
        .await
        .map_err(|e| format!("falha ao reivindicar linha Saga em compensation_required: {e}"))?;
        tx.commit().await?;
        Ok(row.map(
            |(event_id, tenant_id, saga_id, custody_receipt_id, compensation_reason)| {
                SagaCompensationCandidate {
                    event_id,
                    tenant_id,
                    saga_id,
                    custody_receipt_id,
                    compensation_reason,
                    claim_token: claim_token.to_string(),
                }
            },
        ))
    }

    async fn mark_saga_compensated(
        &self,
        candidate: &SagaCompensationCandidate,
    ) -> Result<bool, String> {
        let mut tx = self.pool.begin_relay().await?;
        let res = sqlx::query(
            "UPDATE ask_verified_outbox \
             SET saga_state = 'compensated', \
                 claimed_until = NULL, \
                 claim_token = NULL \
             WHERE event_id = $1 \
               AND claim_token = $2 \
               AND saga_state = 'compensation_required'",
        )
        .bind(&candidate.event_id)
        .bind(&candidate.claim_token)
        .execute(tx.conn())
        .await
        .map_err(|e| format!("falha ao promover linha Saga para compensated: {e}"))?;
        tx.commit().await?;
        Ok(res.rows_affected() == 1)
    }

    async fn defer_saga_compensation(
        &self,
        candidate: &SagaCompensationCandidate,
        retry_after: Duration,
        reason: &str,
    ) -> Result<(), String> {
        let retry_ms = retry_after.as_millis().clamp(1, i64::MAX as u128) as i64;
        let mut tx = self.pool.begin_relay().await?;
        sqlx::query(
            "UPDATE ask_verified_outbox \
             SET claimed_until = now() + ($3::bigint * interval '1 millisecond'), \
                 claim_token = NULL, \
                 compensation_reason = COALESCE($4, compensation_reason) \
             WHERE event_id = $1 \
               AND claim_token = $2 \
               AND saga_state = 'compensation_required'",
        )
        .bind(&candidate.event_id)
        .bind(&candidate.claim_token)
        .bind(retry_ms)
        .bind(reason)
        .execute(tx.conn())
        .await
        .map_err(|e| format!("falha ao agendar backoff de compensação Saga: {e}"))?;
        tx.commit().await?;
        Ok(())
    }

    async fn pending_saga_compensation_count(&self) -> Result<u64, String> {
        let mut tx = self.pool.begin_relay().await?;
        let (count,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM ask_verified_outbox WHERE saga_state = 'compensation_required'",
        )
        .fetch_one(tx.conn())
        .await
        .map_err(|e| format!("falha ao contar compensações Saga pendentes: {e}"))?;
        tx.commit().await?;
        Ok(count.max(0) as u64)
    }
}

/// Reconciliador periódico que re-tenta `custody.compensate` para linhas em
/// `saga_state = 'compensation_required'` usando a mesma chave `saga_id` (`idempotency_key`)
/// e promove para `compensated` em caso de sucesso.
pub struct SagaCompensationReconciler {
    store: Arc<dyn SagaCompensationStore>,
    compensator: Arc<dyn SagaCompensator>,
}

impl SagaCompensationReconciler {
    pub fn new(
        store: Arc<dyn SagaCompensationStore>,
        compensator: Arc<dyn SagaCompensator>,
    ) -> Self {
        Self { store, compensator }
    }

    /// Executa um ciclo unitário de reconciliação de compensação Saga:
    /// 1. Atualiza o gauge `arkhe_ask_saga_compensation_pending`.
    /// 2. Reivindica uma linha em `compensation_required` com `FOR UPDATE SKIP LOCKED`.
    /// 3. Chama `custody.compensate` fora de qualquer transação PostgreSQL usando o mesmo `saga_id`.
    /// 4. Promove para `compensated` em sucesso ou agenda backoff em falha.
    #[tracing::instrument(skip_all, name = "arkhe.ask.saga.reconcile")]
    pub async fn reconcile_once(
        &self,
        lease_duration: Duration,
        retry_backoff: Duration,
    ) -> Result<SagaCompensationCycleOutcome, String> {
        let pending_before = self.store.pending_saga_compensation_count().await?;
        record_saga_compensation_pending(pending_before);

        // uuidv4-allow: security-token (token opaco de lease/fencing não usado como PK B-Tree)
        let claim_token = uuid::Uuid::new_v4().to_string();
        let Some(candidate) = self
            .store
            .claim_next_compensation_required(&claim_token, lease_duration)
            .await?
        else {
            return Ok(SagaCompensationCycleOutcome::Idle);
        };

        if let Some(receipt_id) = candidate.custody_receipt_id.as_deref() {
            match self
                .compensator
                .compensate(
                    &candidate.tenant_id,
                    &candidate.saga_id,
                    receipt_id,
                    "ask_saga_reconciler",
                    &candidate.compensation_reason,
                )
                .await
            {
                Ok(_) => {
                    record_saga_compensation_retry("succeeded");
                    let promoted = self.store.mark_saga_compensated(&candidate).await?;
                    let pending_after = self.store.pending_saga_compensation_count().await?;
                    record_saga_compensation_pending(pending_after);
                    if !promoted {
                        tracing::warn!(
                            saga_id = %candidate.saga_id,
                            event_id = %candidate.event_id,
                            custody_receipt_id = %receipt_id,
                            "lease de reconciliação Saga expirou antes de marcar compensated"
                        );
                    } else {
                        tracing::info!(
                            saga_id = %candidate.saga_id,
                            event_id = %candidate.event_id,
                            custody_receipt_id = %receipt_id,
                            "reconciliador Saga concluiu compensação idempotente e promoveu linha para compensated"
                        );
                    }
                    Ok(SagaCompensationCycleOutcome::Reconciled)
                }
                Err(err) => {
                    record_saga_compensation_retry("failed");
                    self.store
                        .defer_saga_compensation(
                            &candidate,
                            retry_backoff,
                            &candidate.compensation_reason,
                        )
                        .await?;
                    let pending_after = self.store.pending_saga_compensation_count().await?;
                    record_saga_compensation_pending(pending_after);
                    tracing::warn!(
                        saga_id = %candidate.saga_id,
                        event_id = %candidate.event_id,
                        custody_receipt_id = %receipt_id,
                        retry_backoff_ms = retry_backoff.as_millis() as u64,
                        error = %err,
                        "reconciliador Saga falhou ao chamar custody.compensate; mantendo compensation_required com backoff"
                    );
                    Ok(SagaCompensationCycleOutcome::RetryScheduled)
                }
            }
        } else {
            // Falha ocorreu antes de arkhe-custody emitir custody_receipt_id;
            // não há recibo remoto para tombstone e a linha já está bloqueada do relay Kafka.
            let promoted = self.store.mark_saga_compensated(&candidate).await?;
            let pending_after = self.store.pending_saga_compensation_count().await?;
            record_saga_compensation_pending(pending_after);
            if !promoted {
                record_saga_compensation_retry("lease_expired");
                tracing::warn!(
                    saga_id = %candidate.saga_id,
                    event_id = %candidate.event_id,
                    "lease de reconciliação Saga expirou antes de marcar compensated no caminho local_abort"
                );
                return Ok(SagaCompensationCycleOutcome::RetryScheduled);
            }
            record_saga_compensation_retry("local_abort");
            tracing::warn!(
                saga_id = %candidate.saga_id,
                event_id = %candidate.event_id,
                "linha em compensation_required sem custody_receipt_id promovida localmente para compensated"
            );
            Ok(SagaCompensationCycleOutcome::Reconciled)
        }
    }
}

/// Loop assíncrono supervisionado que reconcilia periodicamente linhas em
/// `saga_state = 'compensation_required'` com backoff exponencial e drenagem limpa.
pub async fn run_saga_compensation_reconciler(
    reconciler: Arc<SagaCompensationReconciler>,
    config: SagaReconcilerConfig,
    shutdown: arkhe_supervisor::ShutdownToken,
) {
    let backoff = arkhe_supervisor::BackoffPolicy::new(config.initial_backoff, config.max_backoff);
    let mut backoff_state = backoff.state();

    while !shutdown.is_cancelled() {
        let retry_backoff = backoff_state.next_delay();
        match reconciler
            .reconcile_once(config.lease_duration, retry_backoff)
            .await
        {
            Ok(SagaCompensationCycleOutcome::Reconciled) => {
                backoff_state.reset();
            }
            Ok(SagaCompensationCycleOutcome::Idle) => {
                backoff_state.reset();
                if backoff
                    .sleep_or_shutdown(config.poll_interval, &shutdown)
                    .await
                {
                    break;
                }
            }
            Ok(SagaCompensationCycleOutcome::RetryScheduled) => {
                if backoff.sleep_or_shutdown(retry_backoff, &shutdown).await {
                    break;
                }
            }
            Err(err) => {
                tracing::error!(
                    worker = "saga_compensation_reconciler",
                    attempt = backoff_state.attempts(),
                    backoff_ms = retry_backoff.as_millis() as u64,
                    error = %err,
                    "ciclo do reconciliador Saga falhou; aguardando backoff"
                );
                if backoff.sleep_or_shutdown(retry_backoff, &shutdown).await {
                    break;
                }
            }
        }
    }

    tracing::info!(
        worker = "saga_compensation_reconciler",
        "reconciliador de compensação Saga drenado com sucesso"
    );
}

/// Sink for Kafka dead-letter publication of permanent poison-pill records.
#[async_trait]
pub trait DlqPublisher: Send + Sync {
    async fn publish_dlq(
        &self,
        source_partition: i32,
        source_offset: i64,
        reason: &'static str,
        key: Option<Vec<u8>>,
        value: Option<Vec<u8>>,
    ) -> Result<(), String>;
}

/// Multi-partition Kafka client with dedicated `<topic>.dlq` dead-letter topic.
pub struct KafkaBus {
    pub topic: String,
    pub dlq_topic: String,
    /// Primary partition client (lowest partition ID, typically 0).
    pub partition: Arc<PartitionClient>,
    /// All discovered partition clients keyed by partition ID.
    pub partitions: BTreeMap<i32, Arc<PartitionClient>>,
    /// Partition 0 client for `<topic>.dlq`.
    pub dlq_partition: Arc<PartitionClient>,
}

impl KafkaBus {
    /// Discover all partitions of `topic`, connect partition clients, and ensure
    /// the companion `<topic>.dlq` dead-letter topic is provisioned and connected.
    pub async fn connect(brokers: Vec<String>, topic: String) -> Result<Self, String> {
        let dlq_topic = format!("{topic}.dlq");
        let (partitions, dlq_partition) = tokio::time::timeout(Duration::from_secs(10), async {
            let client = ClientBuilder::new(brokers)
                .build()
                .await
                .map_err(|e| e.to_string())?;
            let topics = client.list_topics().await.map_err(|e| e.to_string())?;

            let mut partition_ids: Vec<i32> = topics
                .iter()
                .find(|t| t.name == topic)
                .map(|t| t.partitions.iter().copied().collect())
                .unwrap_or_else(|| vec![0]);
            if partition_ids.is_empty() {
                partition_ids.push(0);
            }
            partition_ids.sort_unstable();
            partition_ids.dedup();

            let mut partitions = BTreeMap::new();
            for pid in partition_ids {
                let pc = client
                    .partition_client(topic.clone(), pid, UnknownTopicHandling::Error)
                    .await
                    .map_err(|e| e.to_string())?;
                partitions.insert(pid, Arc::new(pc));
            }

            if !topics.iter().any(|t| t.name == dlq_topic) {
                let controller = client
                    .controller_client()
                    .map_err(|e| format!("Kafka controller client unavailable: {e}"))?;
                if let Err(err) = controller.create_topic(&dlq_topic, 1, 1, 5_000).await {
                    let msg = err.to_string();
                    if !msg.contains("TopicAlreadyExists") {
                        return Err(format!("failed to provision DLQ topic {dlq_topic}: {msg}"));
                    }
                }
            }

            let dlq_pc = client
                .partition_client(dlq_topic.clone(), 0, UnknownTopicHandling::Retry)
                .await
                .map_err(|e| format!("failed to connect DLQ topic {dlq_topic}: {e}"))?;

            Ok::<_, String>((partitions, Arc::new(dlq_pc)))
        })
        .await
        .map_err(|_| "Kafka connection timed out")??;

        let partition = partitions
            .values()
            .next()
            .cloned()
            .ok_or_else(|| "Kafka topic has no partitions".to_string())?;

        Ok(Self {
            topic,
            dlq_topic,
            partition,
            partitions,
            dlq_partition,
        })
    }

    /// Deterministically select a partition for `routing_key` (typically `tenant_id`).
    pub fn partition_for_key(&self, routing_key: &str) -> (i32, &Arc<PartitionClient>) {
        let count = self.partitions.len();
        let digest = blake3::hash(routing_key.as_bytes());
        let mut idx_bytes = [0u8; 8];
        idx_bytes.copy_from_slice(&digest.as_bytes()[..8]);
        let target_idx = (u64::from_le_bytes(idx_bytes) as usize) % count;
        let (&pid, client) = self
            .partitions
            .iter()
            .nth(target_idx)
            .expect("KafkaBus has at least one partition");
        (pid, client)
    }

    /// Publish a raw record to a specific partition (useful for multi-partition tests).
    pub async fn produce_raw(&self, partition: i32, record: Record) -> Result<i64, String> {
        let client = self
            .partitions
            .get(&partition)
            .ok_or_else(|| format!("unknown Kafka partition {partition}"))?;
        let offsets = tokio::time::timeout(
            Duration::from_secs(10),
            client.produce(vec![record], Compression::NoCompression),
        )
        .await
        .map_err(|_| "Kafka produce timed out")?
        .map_err(|e| e.to_string())?;
        offsets
            .into_iter()
            .next()
            .ok_or_else(|| "Kafka produce returned no offset".to_string())
    }
}

#[async_trait]
impl DlqPublisher for KafkaBus {
    async fn publish_dlq(
        &self,
        source_partition: i32,
        source_offset: i64,
        reason: &'static str,
        key: Option<Vec<u8>>,
        value: Option<Vec<u8>>,
    ) -> Result<(), String> {
        let mut headers = BTreeMap::new();
        headers.insert("x-dlq-reason".to_string(), reason.as_bytes().to_vec());
        headers.insert("x-source-topic".to_string(), self.topic.as_bytes().to_vec());
        headers.insert(
            "x-source-partition".to_string(),
            source_partition.to_string().into_bytes(),
        );
        headers.insert(
            "x-source-offset".to_string(),
            source_offset.to_string().into_bytes(),
        );
        let record = Record {
            key,
            value,
            headers,
            timestamp: rskafka::chrono::Utc::now(),
        };
        tokio::time::timeout(
            Duration::from_secs(10),
            self.dlq_partition
                .produce(vec![record], Compression::NoCompression),
        )
        .await
        .map_err(|_| "Kafka DLQ publish timed out")?
        .map_err(|e| format!("Kafka DLQ publish failed: {e}"))?;
        Ok(())
    }
}

/// Concorrência máxima padrão para RPCs `produce` por partição em `publish_batch`.
pub const DEFAULT_KAFKA_PUBLISH_BATCH_CONCURRENCY: usize = 8;

/// Seleciona deterministicamente o ID de partição para `routing_key` sobre uma lista
/// ordenada de `partition_ids` usando BLAKE3 (mesmo roteamento de [`KafkaBus::partition_for_key`]).
pub fn select_partition_id(partition_ids: &[i32], routing_key: &str) -> Option<i32> {
    if partition_ids.is_empty() {
        return None;
    }
    let digest = blake3::hash(routing_key.as_bytes());
    let mut idx_bytes = [0u8; 8];
    idx_bytes.copy_from_slice(&digest.as_bytes()[..8]);
    let target_idx = (u64::from_le_bytes(idx_bytes) as usize) % partition_ids.len();
    partition_ids.get(target_idx).copied()
}

/// Contrato testável para envio em lote de registros a uma partição Kafka.
#[async_trait]
pub trait PartitionProduceClient: Send + Sync {
    async fn produce_batch(
        &self,
        records: Vec<Record>,
        compression: Compression,
    ) -> Result<Vec<i64>, String>;
}

#[async_trait]
impl PartitionProduceClient for PartitionClient {
    async fn produce_batch(
        &self,
        records: Vec<Record>,
        compression: Compression,
    ) -> Result<Vec<i64>, String> {
        self.produce(records, compression)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Agrupa eventos por partição preservando a ordem FIFO intra-partição e despacha um único
/// `produce_batch` por partição com concorrência limitada (`max_concurrency`).
pub async fn publish_events_batched_by_partition<P, F>(
    events: &[VerifiedEvent],
    partitions: &BTreeMap<i32, Arc<P>>,
    partition_for_event: F,
    rpc_timeout: Duration,
    max_concurrency: usize,
) -> Result<BatchPublishResult, String>
where
    P: PartitionProduceClient + 'static,
    F: Fn(&VerifiedEvent) -> i32,
{
    if events.is_empty() {
        return Ok(BatchPublishResult::default());
    }

    let headers: BTreeMap<String, Vec<u8>> = crate::telemetry::capture_context()
        .into_iter()
        .map(|(k, v)| (k, v.into_bytes()))
        .collect();
    let timestamp = rskafka::chrono::Utc::now();

    let mut grouped: HashMap<i32, Vec<(String, Record)>> =
        HashMap::with_capacity(partitions.len().min(events.len()));

    for event in events {
        let pid = partition_for_event(event);
        if !partitions.contains_key(&pid) {
            return Err(format!("unknown Kafka partition {pid}"));
        }
        let record = Record {
            key: Some(event.event_id.as_bytes().to_vec()),
            value: Some(serde_json::to_vec(event).map_err(|e| e.to_string())?),
            headers: headers.clone(),
            timestamp,
        };
        grouped
            .entry(pid)
            .or_default()
            .push((event.event_id.clone(), record));
    }

    let semaphore = Arc::new(tokio::sync::Semaphore::new(max_concurrency.max(1)));
    let mut join_set = tokio::task::JoinSet::new();

    for (pid, items) in grouped {
        let client = Arc::clone(
            partitions
                .get(&pid)
                .ok_or_else(|| format!("unknown Kafka partition {pid}"))?,
        );
        let sem = Arc::clone(&semaphore);
        let (event_ids, records): (Vec<String>, Vec<Record>) = items.into_iter().unzip();
        let expected_len = event_ids.len();

        join_set.spawn(async move {
            let _permit = sem
                .acquire_owned()
                .await
                .map_err(|_| "Kafka publish batch semaphore closed".to_string())?;
            let produce_res = tokio::time::timeout(
                rpc_timeout,
                client.produce_batch(records, Compression::NoCompression),
            )
            .await
            .map_err(|_| format!("Kafka produce batch timed out on partition {pid}"))
            .and_then(|res| res);

            let outcome = match produce_res {
                Ok(offsets) if offsets.len() == expected_len => Ok(event_ids),
                Ok(offsets) => Err((
                    event_ids,
                    format!(
                        "Kafka produce batch offset count mismatch on partition {pid}: expected {expected_len}, got {}",
                        offsets.len()
                    ),
                )),
                Err(err) => Err((event_ids, err)),
            };
            Ok::<(i32, Result<Vec<String>, (Vec<String>, String)>), String>((pid, outcome))
        });
    }

    let mut partition_outcomes = Vec::with_capacity(join_set.len());
    while let Some(joined) = join_set.join_next().await {
        let item = joined.map_err(|e| format!("Kafka publish batch task failed: {e}"))??;
        partition_outcomes.push(item);
    }
    partition_outcomes.sort_unstable_by_key(|(pid, _)| *pid);

    let mut result = BatchPublishResult {
        published_event_ids: Vec::with_capacity(events.len()),
        failed_events: Vec::new(),
    };
    for (pid, outcome) in partition_outcomes {
        match outcome {
            Ok(ids) => result.published_event_ids.extend(ids),
            Err((ids, err)) => {
                for event_id in ids {
                    result.failed_events.push(BatchPublishFailure {
                        event_id,
                        partition_id: Some(pid),
                        error: err.clone(),
                    });
                }
            }
        }
    }

    Ok(result)
}

/// Executa o ciclo de outbox relay em lote sob lease limitado:
/// 1) `claim_next_pending_batch` em 1 transação curta;
/// 2) `publisher.publish_batch` completamente fora de qualquer transação SQL;
/// 3) `mark_published_batch` para IDs confirmados e `release_claim_batch` apenas para falhos.
pub async fn relay_batch_with_lease<S: OutboxRelayStore + ?Sized>(
    store: &S,
    publisher: &dyn EventPublisher,
    claim_token: &str,
    lease_duration: Duration,
    limit: usize,
) -> Result<OutboxBatchOutcome, String> {
    if limit == 0 {
        return Ok(OutboxBatchOutcome::default());
    }

    // Etapa 1: transação curta única para reivindicar até `limit` eventos em ordem FIFO.
    let claimed = store
        .claim_next_pending_batch(claim_token, lease_duration, limit)
        .await?;
    if claimed.is_empty() {
        return Ok(OutboxBatchOutcome::default());
    }

    let claimed_count = claimed.len();
    let all_claimed_ids: Vec<String> = claimed.iter().map(|c| c.event_id.clone()).collect();

    let mut events = Vec::with_capacity(claimed_count);
    let mut first_trace_context: Option<HashMap<String, String>> = None;
    for row in claimed {
        match serde_json::from_value::<VerifiedEvent>(row.payload) {
            Ok(ev) => events.push(ev),
            Err(err) => {
                let _ = store
                    .release_claim_batch(&all_claimed_ids, claim_token)
                    .await;
                return Err(format!(
                    "falha ao desserializar evento '{}' do outbox: {err}",
                    row.event_id
                ));
            }
        }
        if first_trace_context.is_none() {
            if let Ok(ctx) = serde_json::from_value::<HashMap<String, String>>(row.trace_context) {
                if !ctx.is_empty() {
                    first_trace_context = Some(ctx);
                }
            }
        }
    }

    // Etapa 2: publicação em lote no Kafka completamente fora de qualquer transação PostgreSQL.
    let span = tracing::info_span!(
        "arkhe.ask.proof.publish_batch",
        otel.kind = "producer",
        messaging.system = "kafka",
        messaging.batch.message_count = claimed_count
    );
    if let Some(ref context) = first_trace_context {
        crate::telemetry::restore_parent(&span, context);
    }

    let publish_res = tokio::time::timeout(
        Duration::from_secs(10),
        publisher.publish_batch(&events).instrument(span),
    )
    .await
    .map_err(|_| "Kafka publish_batch timed out".to_string())
    .and_then(|res| res);

    let report = match publish_res {
        Ok(report) => report,
        Err(err) => {
            let _ = store
                .release_claim_batch(&all_claimed_ids, claim_token)
                .await;
            return Err(err);
        }
    };

    // Etapa 3a: confirmar em uma única transação apenas os eventos aceitos pelo broker.
    let acked_count = if !report.published_event_ids.is_empty() {
        let updated = store
            .mark_published_batch(&report.published_event_ids, claim_token)
            .await?;
        if (updated as usize) < report.published_event_ids.len() {
            tracing::warn!(
                expected = report.published_event_ids.len(),
                updated,
                "alguns leases do outbox foram reivindicados por outro worker ou já publicados antes do ack em lote"
            );
        }
        updated
    } else {
        0
    };

    // Etapa 3b: liberar em uma única transação apenas os leases dos eventos que falharam.
    let mut released_event_ids = Vec::new();
    if !report.failed_events.is_empty() {
        let failed_ids = report.failed_event_ids();
        match store.release_claim_batch(&failed_ids, claim_token).await {
            Ok(_) => {
                released_event_ids = failed_ids;
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    failed_count = failed_ids.len(),
                    "falha ao liberar lease em lote para eventos com erro de publicação; aguardando expiração do lease"
                );
            }
        }
    }

    Ok(OutboxBatchOutcome {
        claimed_count,
        published_event_ids: report.published_event_ids,
        released_event_ids,
        acked_count,
        publish_errors: report.failed_events,
    })
}

#[async_trait]
impl EventPublisher for KafkaBus {
    async fn publish(&self, event: &VerifiedEvent) -> Result<(), String> {
        let record = Record {
            key: Some(event.event_id.as_bytes().to_vec()),
            value: Some(serde_json::to_vec(event).map_err(|e| e.to_string())?),
            headers: crate::telemetry::capture_context()
                .into_iter()
                .map(|(k, v)| (k, v.into_bytes()))
                .collect(),
            timestamp: rskafka::chrono::Utc::now(),
        };
        let (_pid, client) = self.partition_for_key(&event.proof.tenant_id);
        client
            .produce(vec![record], Compression::NoCompression)
            .await
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn publish_batch(&self, events: &[VerifiedEvent]) -> Result<BatchPublishResult, String> {
        publish_events_batched_by_partition(
            events,
            &self.partitions,
            |event| self.partition_for_key(&event.proof.tenant_id).0,
            Duration::from_secs(10),
            DEFAULT_KAFKA_PUBLISH_BATCH_CONCURRENCY,
        )
        .await
    }
}
