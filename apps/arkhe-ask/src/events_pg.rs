//! Adaptador PostgreSQL `PgProofJournal` e execução SQL de lotes selados para `arkhe-ask`.

use crate::events::{
    compute_kafka_offset_lag, external_client_timeout, parse_kafka_record, serialize_kafka_headers,
    ClaimedOutboxEvent, ConsumeRecordError, DlqPublisher, EventPublisher, KafkaBus,
    PoisonPillReason, ProofJournal, SagaState, DEFAULT_KAFKA_OFFSET_LAG_CONCURRENCY,
    DEFAULT_KAFKA_OFFSET_LAG_TIMEOUT, DEFAULT_OUTBOX_LEASE_DURATION, DEFAULT_OUTBOX_MAX_BATCH_SIZE,
};
use crate::events_custody::{
    parse_hex32, AnchorFrontier, AnchorHead, AskAnchorCustodyProof, AskCustodyConfig, MmrHead,
    VerifiedEvent,
};
use crate::pipeline::CitationProof;
use crate::rls::RlsPool;
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope},
    Digest32,
};
use arkhe_wormgraph::{anchor::SignedCheckpoint, regenerate::advance_peaks, WormGraph};
use async_trait::async_trait;
use futures_util::stream::{self, StreamExt};
use rskafka::client::partition::{OffsetAt, PartitionClient};
use sqlx::{PgConnection, PgPool};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    ops::Range,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tracing::Instrument;

const MAX_ANCHOR_COMMIT_RETRIES: usize = 5;

/// Consulta SQL em lote para reivindicar até `$3` eventos elegíveis (`saga_state = 'custody_committed'`)
/// em `ask_verified_outbox` sob lease limitado em uma única transação PostgreSQL.
pub const CLAIM_NEXT_PENDING_BATCH_SQL: &str = "WITH candidates AS ( \
     SELECT event_id \
     FROM ask_verified_outbox \
     WHERE published_at IS NULL \
       AND saga_state = 'custody_committed' \
       AND (claimed_until IS NULL OR claimed_until <= now()) \
     ORDER BY created_at, event_id \
     FOR UPDATE SKIP LOCKED \
     LIMIT $3 \
 ) \
 UPDATE ask_verified_outbox o \
 SET claimed_until = now() + ($2::bigint * interval '1 millisecond'), \
     claim_token = $1 \
 FROM candidates c \
 WHERE o.event_id = c.event_id \
 RETURNING o.event_id, o.payload, o.trace_context";

/// Consulta SQL em lote para confirmar publicação (`published_at = now()`) de um conjunto
/// de `event_id`s cujo lease ainda pertence a `$2` (`claim_token`).
pub const MARK_PUBLISHED_BATCH_SQL: &str = "UPDATE ask_verified_outbox \
 SET published_at = now(), claimed_until = NULL, claim_token = NULL \
 WHERE event_id = ANY($1::text[]) \
   AND claim_token = $2 \
   AND published_at IS NULL";

/// Consulta SQL em lote para liberar leases (`claimed_until = NULL, claim_token = NULL`)
/// de um conjunto de `event_id`s ainda não publicados após falha parcial ou total no publish.
pub const RELEASE_CLAIM_BATCH_SQL: &str = "UPDATE ask_verified_outbox \
 SET claimed_until = NULL, claim_token = NULL \
 WHERE event_id = ANY($1::text[]) \
   AND claim_token = $2 \
   AND published_at IS NULL";

/// Contrato de execução SQL para claim, confirmação e liberação em lote do outbox relay.
#[async_trait]
pub trait OutboxRelayBatchSqlExecutor: Send + Sync {
    async fn claim_next_pending_batch(
        &self,
        sql: &'static str,
        claim_token: &str,
        lease_ms: i64,
        max_batch_size: i64,
    ) -> Result<Vec<ClaimedOutboxEvent>, String>;

    async fn mark_published_batch(
        &self,
        sql: &'static str,
        claim_token: &str,
        event_ids: &[String],
    ) -> Result<u64, String>;

    async fn release_claim_batch(
        &self,
        sql: &'static str,
        claim_token: &str,
        event_ids: &[String],
    ) -> Result<u64, String>;
}

struct PgOutboxRelayBatchExecutor<'a>(&'a PgProofJournal);

#[async_trait]
impl OutboxRelayBatchSqlExecutor for PgOutboxRelayBatchExecutor<'_> {
    async fn claim_next_pending_batch(
        &self,
        sql: &'static str,
        claim_token: &str,
        lease_ms: i64,
        max_batch_size: i64,
    ) -> Result<Vec<ClaimedOutboxEvent>, String> {
        if max_batch_size <= 0 {
            return Ok(Vec::new());
        }
        let mut tx = self.0.pool.begin_relay().await?;
        let rows: Vec<(String, serde_json::Value, serde_json::Value)> = sqlx::query_as(sql)
            .bind(claim_token)
            .bind(lease_ms)
            .bind(max_batch_size)
            .fetch_all(tx.conn())
            .await
            .map_err(|e| e.to_string())?;
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .map(|(event_id, payload, trace_context)| ClaimedOutboxEvent {
                event_id,
                payload,
                trace_context,
            })
            .collect())
    }

    async fn mark_published_batch(
        &self,
        sql: &'static str,
        claim_token: &str,
        event_ids: &[String],
    ) -> Result<u64, String> {
        if event_ids.is_empty() {
            return Ok(0);
        }
        let mut tx = self.0.pool.begin_relay().await?;
        let res = sqlx::query(sql)
            .bind(event_ids)
            .bind(claim_token)
            .execute(tx.conn())
            .await
            .map_err(|e| e.to_string())?;
        tx.commit().await?;
        Ok(res.rows_affected())
    }

    async fn release_claim_batch(
        &self,
        sql: &'static str,
        claim_token: &str,
        event_ids: &[String],
    ) -> Result<u64, String> {
        if event_ids.is_empty() {
            return Ok(0);
        }
        let mut tx = self.0.pool.begin_relay().await?;
        let res = sqlx::query(sql)
            .bind(event_ids)
            .bind(claim_token)
            .execute(tx.conn())
            .await
            .map_err(|e| e.to_string())?;
        tx.commit().await?;
        Ok(res.rows_affected())
    }
}

/// Concorrência limitada padrão para preparação de candidatos de lote (`prepare_batch_candidate`).
pub const DEFAULT_BATCH_PREPARE_CONCURRENCY: usize = 4;

/// Teto máximo permitido de concorrência em voo na preparação de candidatos de lote.
pub const MAX_BATCH_PREPARE_CONCURRENCY: usize = 64;

/// Configuração validada (fail-closed) de concorrência limitada para preparação de candidatos em lote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchPrepareConcurrency(usize);

impl Default for BatchPrepareConcurrency {
    fn default() -> Self {
        Self(DEFAULT_BATCH_PREPARE_CONCURRENCY)
    }
}

impl BatchPrepareConcurrency {
    /// Constrói uma configuração validada exigindo `1..=MAX_BATCH_PREPARE_CONCURRENCY`.
    pub fn new(max_in_flight: usize) -> Result<Self, String> {
        if max_in_flight == 0 {
            return Err("FAIL_CLOSED: BatchPrepareConcurrency deve ser >= 1".into());
        }
        if max_in_flight > MAX_BATCH_PREPARE_CONCURRENCY {
            return Err(format!(
                "FAIL_CLOSED: BatchPrepareConcurrency ({max_in_flight}) excede o teto máximo ({MAX_BATCH_PREPARE_CONCURRENCY})"
            ));
        }
        Ok(Self(max_in_flight))
    }

    /// Concorrência estritamente sequencial (`1`).
    pub const fn sequential() -> Self {
        Self(1)
    }

    /// Retorna o limite máximo de tarefas em voo (`K`).
    pub const fn get(self) -> usize {
        self.0
    }
}

/// Resultado preparado de um item de lote associado ao índice de offset original.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedPreparedCandidate<T> {
    pub offset_index: usize,
    pub offset: i64,
    pub outcome: T,
}

/// Executa a preparação de candidatos de lote com concorrência limitada
/// (`futures_util::stream::iter(...).buffered(K)`) e preservação determinística
/// da ordem por `offset_index`.
pub async fn prepare_candidates_ordered<Item, Out, Fut, F>(
    items: Vec<(usize, i64, Item)>,
    concurrency: BatchPrepareConcurrency,
    mut prepare: F,
) -> Result<Vec<IndexedPreparedCandidate<Out>>, String>
where
    F: FnMut(Item) -> Fut,
    Fut: std::future::Future<Output = Out>,
{
    let expected_len = items.len();
    let results: Vec<IndexedPreparedCandidate<Out>> =
        stream::iter(items.into_iter().map(|(offset_index, offset, item)| {
            let fut = prepare(item);
            async move {
                let outcome = fut.await;
                IndexedPreparedCandidate {
                    offset_index,
                    offset,
                    outcome,
                }
            }
        }))
        .buffered(concurrency.get())
        .collect()
        .await;
    verify_deterministic_offset_order(&results, expected_len)?;
    Ok(results)
}

/// Resultado pré-buscado de uma partição Kafka pronto para processamento determinístico.
#[derive(Debug)]
pub struct PrefetchedPartition {
    pub partition_id: i32,
    pub current_offset: i64,
    pub earliest_offset: i64,
    pub records: Vec<rskafka::record::RecordAndOffset>,
    pub high_watermark: i64,
}

/// Contrato testável para leitura de `OffsetAt::Earliest` e busca de lote em uma partição Kafka.
#[async_trait]
pub trait PartitionFetchClient: Send + Sync {
    /// Consulta o menor offset retido (`OffsetAt::Earliest`) na partição.
    async fn earliest_offset(&self) -> Result<i64, String>;

    /// Busca registros a partir de `offset`, retornando `(records, high_watermark)`.
    async fn fetch_records(
        &self,
        offset: i64,
        bytes: Range<i32>,
        max_wait_ms: i32,
    ) -> Result<(Vec<rskafka::record::RecordAndOffset>, i64), String>;
}

#[async_trait]
impl PartitionFetchClient for PartitionClient {
    async fn earliest_offset(&self) -> Result<i64, String> {
        self.get_offset(OffsetAt::Earliest)
            .await
            .map_err(|e| e.to_string())
    }

    async fn fetch_records(
        &self,
        offset: i64,
        bytes: Range<i32>,
        max_wait_ms: i32,
    ) -> Result<(Vec<rskafka::record::RecordAndOffset>, i64), String> {
        self.fetch_records(offset, bytes, max_wait_ms)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Pré-busca em paralelo (`JoinSet` + `Semaphore`) `OffsetAt::Earliest` e lotes de registros
/// para todas as partições, falhando fechado em caso de retention gap (`current_offset < earliest`)
/// e retornando `Vec<PrefetchedPartition>` ordenado deterministicamente por `partition_id`.
pub async fn prefetch_partition_batches<P>(
    partitions: &BTreeMap<i32, Arc<P>>,
    cursors: &HashMap<i32, i64>,
    rpc_timeout: Duration,
    max_concurrency: usize,
) -> Result<Vec<PrefetchedPartition>, String>
where
    P: PartitionFetchClient + 'static,
{
    if partitions.is_empty() {
        return Ok(Vec::new());
    }
    let semaphore = Arc::new(tokio::sync::Semaphore::new(max_concurrency.max(1)));
    let mut join_set = tokio::task::JoinSet::new();

    for (&partition_id, partition_client) in partitions {
        let current_offset = cursors.get(&partition_id).copied().unwrap_or(0);
        let client = Arc::clone(partition_client);
        let sem = Arc::clone(&semaphore);
        join_set.spawn(async move {
            let _permit = sem
                .acquire_owned()
                .await
                .map_err(|_| "Kafka prefetch semaphore closed".to_string())?;
            let earliest_offset = tokio::time::timeout(rpc_timeout, client.earliest_offset())
                .await
                .map_err(|_| "Kafka earliest offset timed out".to_string())??;
            if current_offset < earliest_offset {
                tracing::error!(
                    partition = partition_id,
                    cursor_offset = current_offset,
                    earliest_offset = earliest_offset,
                    "Kafka retention gap detected; halting consumption until manual replay"
                );
                return Err("Kafka retention gap; manual replay required".into());
            }
            let (records, high_watermark) = tokio::time::timeout(
                rpc_timeout,
                client.fetch_records(current_offset, 1..1_048_576, 100),
            )
            .await
            .map_err(|_| "Kafka fetch timed out".to_string())??;
            Ok::<PrefetchedPartition, String>(PrefetchedPartition {
                partition_id,
                current_offset,
                earliest_offset,
                records,
                high_watermark,
            })
        });
    }

    let mut prefetched = Vec::with_capacity(partitions.len());
    while let Some(joined) = join_set.join_next().await {
        let item = joined.map_err(|e| format!("Kafka prefetch task failed: {e}"))??;
        prefetched.push(item);
    }
    prefetched.sort_unstable_by_key(|item| item.partition_id);
    Ok(prefetched)
}

fn verify_deterministic_offset_order<T>(
    results: &[IndexedPreparedCandidate<T>],
    expected_len: usize,
) -> Result<(), String> {
    if results.len() != expected_len {
        return Err(format!(
            "FAIL_CLOSED: quantidade de candidatos preparados ({}) diverge do lote ({expected_len})",
            results.len()
        ));
    }
    for (expected_idx, item) in results.iter().enumerate() {
        if item.offset_index != expected_idx {
            return Err(format!(
                "FAIL_CLOSED: violação de ordem determinística de offsets: esperado índice {expected_idx}, obtido {}",
                item.offset_index
            ));
        }
    }
    Ok(())
}

/// Consulta SQL em lote para inserir âncoras de custódia em uma única instrução `INSERT ... SELECT FROM UNNEST`.
pub const INSERT_CUSTODY_ANCHORS_BATCH_SQL: &str = "INSERT INTO ask_proof_anchors( \
        event_id, payload, envelope, policy_digest, custody_proof, leaf_count, batch_checkpoint_id \
     ) \
     SELECT u.event_id, u.payload, u.envelope, $1::text, u.custody_proof, u.leaf_count, u.batch_checkpoint_id \
     FROM UNNEST( \
         $2::text[], \
         $3::jsonb[], \
         $4::jsonb[], \
         $5::jsonb[], \
         $6::bigint[], \
         $7::text[] \
     ) AS u(event_id, payload, envelope, custody_proof, leaf_count, batch_checkpoint_id) \
     ON CONFLICT(event_id) DO UPDATE SET event_id = EXCLUDED.event_id \
     WHERE ask_proof_anchors.payload = EXCLUDED.payload \
       AND ask_proof_anchors.envelope = EXCLUDED.envelope \
       AND ask_proof_anchors.policy_digest = EXCLUDED.policy_digest \
     RETURNING event_id, anchored_at";

/// Candidato de fronteira MMR identificado durante a vetorização de um lote de custódia.
#[derive(Debug, Clone)]
pub struct CustodyAnchorFrontierCandidate {
    pub event_id: String,
    pub checkpoint: SignedCheckpoint,
}

/// Colunas vetorizadas para inserção em lote único via [`INSERT_CUSTODY_ANCHORS_BATCH_SQL`].
#[derive(Debug, Clone)]
pub struct CustodyAnchorBatchColumns {
    pub event_ids: Vec<String>,
    pub payloads: Vec<serde_json::Value>,
    pub envelopes: Vec<serde_json::Value>,
    pub custody_proofs: Vec<serde_json::Value>,
    pub leaf_counts: Vec<i64>,
    pub batch_checkpoint_ids: Vec<String>,
    pub committed_envelopes: Vec<EvidenceEnvelope>,
    pub frontier_candidate: Option<CustodyAnchorFrontierCandidate>,
}

impl CustodyAnchorBatchColumns {
    /// Vetoriza eventos, payloads e provas de custódia seladas para execução em lote único.
    pub fn from_sealed_batch(
        new_events: &[VerifiedEvent],
        new_payloads: &[serde_json::Value],
        sealed_batch: Vec<(EvidenceEnvelope, AskAnchorCustodyProof)>,
    ) -> Result<Self, String> {
        if new_events.len() != new_payloads.len() || new_events.len() != sealed_batch.len() {
            return Err("custody batch vector length mismatch".into());
        }

        let cap = sealed_batch.len();
        let mut event_ids = Vec::with_capacity(cap);
        let mut payloads = Vec::with_capacity(cap);
        let mut envelopes = Vec::with_capacity(cap);
        let mut custody_proofs = Vec::with_capacity(cap);
        let mut leaf_counts = Vec::with_capacity(cap);
        let mut batch_checkpoint_ids = Vec::with_capacity(cap);
        let mut committed_envelopes = Vec::with_capacity(cap);
        let mut frontier_candidate = None;

        for ((event, payload_json), (envelope, custody_proof)) in
            new_events.iter().zip(new_payloads.iter()).zip(sealed_batch)
        {
            let epoch = custody_proof
                .epoch_proof
                .as_ref()
                .ok_or_else(|| "batch seal missing epoch_proof".to_string())?;
            let leaf_pos = i64::try_from(
                epoch
                    .leaf_index
                    .checked_add(1)
                    .ok_or_else(|| "leaf_index overflow".to_string())?,
            )
            .map_err(|_| "leaf_count exceeds i64::MAX".to_string())?;
            let env_json = serde_json::to_value(&envelope).map_err(|e| e.to_string())?;
            let proof_json = serde_json::to_value(&custody_proof).map_err(|e| e.to_string())?;

            if leaf_pos as u64 == custody_proof.checkpoint.leaf_count {
                frontier_candidate = Some(CustodyAnchorFrontierCandidate {
                    event_id: event.event_id.clone(),
                    checkpoint: custody_proof.checkpoint,
                });
            }

            event_ids.push(event.event_id.clone());
            payloads.push(payload_json.clone());
            envelopes.push(env_json);
            custody_proofs.push(proof_json);
            leaf_counts.push(leaf_pos);
            batch_checkpoint_ids.push(epoch.batch_checkpoint_id.clone());
            committed_envelopes.push(envelope);
        }

        Ok(Self {
            event_ids,
            payloads,
            envelopes,
            custody_proofs,
            leaf_counts,
            batch_checkpoint_ids,
            committed_envelopes,
            frontier_candidate,
        })
    }

    pub fn len(&self) -> usize {
        self.event_ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.event_ids.is_empty()
    }
}

/// Candidato classificado para commit em lote a partir do pré-carregamento de outbox e âncoras.
#[derive(Debug, Clone)]
pub enum BatchCandidate {
    AlreadyAnchored {
        envelope: EvidenceEnvelope,
    },
    New {
        event: VerifiedEvent,
        payload_json: serde_json::Value,
    },
}

struct PendingBatchEntry {
    candidate: BatchCandidate,
    next_offset: i64,
}

enum HeadFenceCheck {
    Matched,
    Diverged(AnchorFrontier),
}

struct QuarantineRecord<'a> {
    topic: &'a str,
    partition: i32,
    record: &'a rskafka::record::RecordAndOffset,
    expected_cursor: i64,
    next_cursor: i64,
    reason: PoisonPillReason,
    detail: &'a str,
}

pub struct PgProofJournal {
    pub(crate) pool: RlsPool,
    pub graph: Arc<WormGraph>,
    custody: Option<Arc<AskCustodyConfig>>,
    rekor: Option<Arc<dyn arkhe_chain::RekorSubmitter>>,
    external_timeout: Duration,
    max_batch_size: usize,
    batch_prepare_concurrency: BatchPrepareConcurrency,
    frontier: Arc<tokio::sync::RwLock<AnchorFrontier>>,
}
impl PgProofJournal {
    pub async fn connect(pool: impl Into<RlsPool>) -> Result<Self, String> {
        Self::connect_with_custody(pool, None).await
    }

    pub async fn connect_with_custody(
        pool: impl Into<RlsPool>,
        custody: Option<Arc<AskCustodyConfig>>,
    ) -> Result<Self, String> {
        let pool = pool.into();
        pool.migrate_if_privileged().await?;
        let graph = Arc::new(WormGraph::new());
        type ReplayAnchorRow = (
            String,
            sqlx::types::chrono::DateTime<sqlx::types::chrono::Utc>,
            serde_json::Value,
            Option<String>,
            Option<serde_json::Value>,
            Option<i64>,
            Option<String>,
        );
        let mut tx = pool.begin_system().await?;
        let rows: Vec<ReplayAnchorRow> = sqlx::query_as(
            "SELECT event_id, anchored_at, envelope, policy_digest, custody_proof, leaf_count, batch_checkpoint_id \
             FROM ask_proof_anchors \
             ORDER BY leaf_count ASC NULLS LAST, anchored_at ASC, event_id ASC",
        )
        .fetch_all(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await?;
        let mut frontier = AnchorFrontier::default();
        let mut expected_leaf_count: u64 = 1;
        let mut last_checkpoint_leaf_count: Option<u64> = None;
        for (
            event_id,
            anchored_at,
            value,
            policy_col,
            proof_val,
            leaf_count_col,
            batch_checkpoint_id_col,
        ) in rows
        {
            let envelope: EvidenceEnvelope =
                serde_json::from_value(value).map_err(|e| e.to_string())?;
            let parsed_proof: Option<AskAnchorCustodyProof> = proof_val
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| format!("malformed custody_proof JSON on replay: {e}"))?;
            if let Some(ref cfg) = custody {
                cfg.verify_replayed_anchor(
                    &envelope,
                    policy_col.as_deref(),
                    parsed_proof.as_ref(),
                )?;
                let col_lc = leaf_count_col
                    .and_then(|v| u64::try_from(v).ok())
                    .ok_or_else(|| {
                        "replayed anchor rejected: missing or invalid leaf_count column".to_string()
                    })?;
                if col_lc != expected_leaf_count {
                    return Err(format!(
                        "replayed anchor sequence gap detected: expected leaf_count={}, got col={}",
                        expected_leaf_count, col_lc
                    ));
                }
                let proof = parsed_proof
                    .as_ref()
                    .expect("verify_replayed_anchor requires custody_proof");
                let cp = &proof.checkpoint;
                if let Some(ref epoch) = proof.epoch_proof {
                    if let Some(col_batch_id) = batch_checkpoint_id_col.as_deref() {
                        if col_batch_id != epoch.batch_checkpoint_id {
                            return Err(
                                "replayed anchor rejected: batch_checkpoint_id column mismatch"
                                    .into(),
                            );
                        }
                    }
                    let expected_pos = epoch
                        .leaf_index
                        .checked_add(1)
                        .ok_or_else(|| "leaf_index overflow on replay".to_string())?;
                    if col_lc != expected_pos
                        || cp.leaf_count < col_lc
                        || cp.peaks.len() != cp.leaf_count.count_ones() as usize
                    {
                        return Err(format!(
                            "replayed anchor rejected: epoch leaf_count mismatch (col={}, epoch_pos={}, checkpoint={})",
                            col_lc, expected_pos, cp.leaf_count
                        ));
                    }
                } else {
                    if batch_checkpoint_id_col.is_some() {
                        return Err(
                            "replayed anchor rejected: batch_checkpoint_id column present without epoch_proof"
                                .into(),
                        );
                    }
                    if cp.leaf_count != col_lc || cp.peaks.len() != col_lc.count_ones() as usize {
                        return Err(format!(
                            "replayed anchor sequence gap detected: expected leaf_count={}, got col={} checkpoint={}",
                            expected_leaf_count, col_lc, cp.leaf_count
                        ));
                    }
                }
                expected_leaf_count = expected_leaf_count
                    .checked_add(1)
                    .ok_or_else(|| "anchor leaf_count overflow on replay".to_string())?;
            }
            let snap = advance_peaks(frontier.leaf_count, &frontier.peaks, envelope.record_hash)
                .map_err(|e| format!("MMR replay advance_peaks failed: {e:?}"))?;
            if let Some(ref proof) = parsed_proof {
                let expected_peaks: Vec<[u8; 32]> = snap.peaks.iter().map(|p| p.0).collect();
                if proof.epoch_proof.is_some() {
                    if proof.checkpoint.leaf_count < snap.leaf_count {
                        return Err(
                            "replayed anchor rejected: epoch checkpoint leaf_count precedes anchor position"
                                .into(),
                        );
                    }
                    if proof.checkpoint.leaf_count == snap.leaf_count
                        && (proof.checkpoint.peaks != expected_peaks
                            || proof.checkpoint.root != snap.root.0)
                    {
                        return Err(
                            "replayed anchor rejected: epoch custody_proof MMR checkpoint diverges from anchor chain"
                                .into(),
                        );
                    }
                } else if proof.checkpoint.leaf_count != snap.leaf_count
                    || proof.checkpoint.peaks != expected_peaks
                    || proof.checkpoint.root != snap.root.0
                {
                    return Err(
                        "replayed anchor rejected: custody_proof MMR checkpoint diverges from anchor chain"
                            .into(),
                    );
                }
                last_checkpoint_leaf_count = Some(proof.checkpoint.leaf_count);
            }
            frontier = AnchorFrontier {
                leaf_count: snap.leaf_count,
                peaks: snap.peaks,
                last_event_id: Some(event_id),
                last_anchored_at: Some(anchored_at),
            };
            graph.append_verified(envelope).await?;
        }
        if custody.is_some() {
            if let Some(cp_lc) = last_checkpoint_leaf_count {
                if cp_lc != frontier.leaf_count {
                    return Err(format!(
                        "replayed anchor rejected: trailing epoch checkpoint expects leaf_count={}, got {}",
                        cp_lc, frontier.leaf_count
                    ));
                }
            }
        }
        Ok(Self {
            pool,
            graph,
            custody,
            rekor: None,
            external_timeout: external_client_timeout("ARKHE_ASK_EXTERNAL_TIMEOUT_MS"),
            max_batch_size: DEFAULT_OUTBOX_MAX_BATCH_SIZE,
            batch_prepare_concurrency: BatchPrepareConcurrency::default(),
            frontier: Arc::new(tokio::sync::RwLock::new(frontier)),
        })
    }

    pub fn with_rekor_submitter(mut self, rekor: Arc<dyn arkhe_chain::RekorSubmitter>) -> Self {
        self.rekor = Some(rekor);
        self
    }

    pub fn rls_pool(&self) -> &RlsPool {
        &self.pool
    }

    pub fn pool(&self) -> &PgPool {
        self.pool.raw_pool()
    }

    /// Override the bounded timeout enforced on KMS, TSA, and Rekor calls.
    pub fn with_external_timeout(mut self, timeout: Duration) -> Self {
        self.external_timeout = timeout;
        self
    }

    /// Override the maximum number of contiguous Kafka records batched into one
    /// epoch MMR checkpoint per worker tick.
    pub fn with_max_batch_size(mut self, max_batch_size: usize) -> Self {
        self.max_batch_size = max_batch_size.max(1);
        self
    }

    pub fn max_batch_size(&self) -> usize {
        self.max_batch_size
    }

    /// Configura a concorrência limitada para preparação de candidatos em lote.
    pub fn with_batch_prepare_concurrency(mut self, concurrency: BatchPrepareConcurrency) -> Self {
        self.batch_prepare_concurrency = concurrency;
        self
    }

    /// Retorna a concorrência limitada configurada para preparação de candidatos em lote.
    pub fn batch_prepare_concurrency(&self) -> BatchPrepareConcurrency {
        self.batch_prepare_concurrency
    }

    /// Create a sibling journal view sharing the rehydrated graph, custody config,
    /// cached MMR peak frontier, and Rekor submitter, but backed by an isolated
    /// PostgreSQL connection pool.
    pub fn with_pool(&self, pool: PgPool) -> Self {
        Self {
            pool: RlsPool::new(pool),
            graph: Arc::clone(&self.graph),
            custody: self.custody.clone(),
            rekor: self.rekor.clone(),
            external_timeout: self.external_timeout,
            max_batch_size: self.max_batch_size,
            batch_prepare_concurrency: self.batch_prepare_concurrency,
            frontier: Arc::clone(&self.frontier),
        }
    }

    /// Count unpublished rows currently eligible for Kafka relay in `ask_verified_outbox`.
    pub async fn pending_outbox_count(&self) -> Result<u64, String> {
        let mut tx = self.pool.begin_relay().await?;
        let (count,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM ask_verified_outbox \
             WHERE published_at IS NULL \
               AND saga_state = 'custody_committed'",
        )
        .fetch_one(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await?;
        Ok(count.max(0) as u64)
    }

    /// Count quarantined poison-pill rows currently stored in `ask_kafka_quarantine`
    /// via the audited `SECURITY DEFINER` RPC `ask_quarantine_count()`.
    pub async fn quarantine_row_count(&self) -> Result<u64, String> {
        let mut tx = self.pool.begin_quarantine_worker().await?;
        let (count,): (i64,) = sqlx::query_as("SELECT ask_quarantine_count()")
            .fetch_one(tx.conn())
            .await
            .map_err(|e| e.to_string())?;
        tx.commit().await?;
        Ok(count.max(0) as u64)
    }

    /// Expurga linhas expiradas de `ask_kafka_quarantine` (`expires_at <= now_unix_secs`)
    /// por meio da RPC `SECURITY DEFINER` `ask_quarantine_purge_expired(p_now TIMESTAMPTZ)`.
    pub async fn purge_expired_quarantine(&self, now_unix_secs: i64) -> Result<u64, String> {
        let mut tx = self.pool.begin_quarantine_worker().await?;
        let (deleted,): (i64,) = sqlx::query_as(
            "SELECT ask_quarantine_purge_expired(to_timestamp($1::double precision))",
        )
        .bind(now_unix_secs as f64)
        .fetch_one(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await?;
        Ok(deleted.max(0) as u64)
    }

    async fn update_cached_frontier(&self, next: AnchorFrontier) {
        let mut guard = self.frontier.write().await;
        if next.leaf_count >= guard.leaf_count {
            *guard = next;
        }
    }

    /// Resolve the latest indexed MMR anchor head in `O(1)` via
    /// `ORDER BY leaf_count DESC LIMIT 1`.
    ///
    /// Fails closed if the latest row is missing `custody_proof`, has a
    /// mismatched `leaf_count`, or violates `peaks.len() == leaf_count.count_ones()`.
    pub async fn load_latest_anchor_head(conn: &mut PgConnection) -> Result<AnchorHead, String> {
        let latest: Option<(String, i64, Option<serde_json::Value>)> = sqlx::query_as(
            "SELECT event_id, leaf_count, custody_proof \
             FROM ask_proof_anchors \
             WHERE leaf_count IS NOT NULL \
             ORDER BY leaf_count DESC \
             LIMIT 1",
        )
        .fetch_optional(conn)
        .await
        .map_err(|e| e.to_string())?;

        let Some((event_id, leaf_count_raw, proof_val)) = latest else {
            return Ok(AnchorHead::empty());
        };
        let leaf_count = u64::try_from(leaf_count_raw)
            .map_err(|_| format!("invalid negative anchor leaf_count: {leaf_count_raw}"))?;
        if leaf_count == 0 {
            return Err("anchor head leaf_count must be >= 1".into());
        }
        let proof_json =
            proof_val.ok_or_else(|| "anchor head row missing custody_proof payload".to_string())?;
        let custody_proof: AskAnchorCustodyProof = serde_json::from_value(proof_json)
            .map_err(|e| format!("malformed custody_proof JSON at anchor head: {e}"))?;
        if custody_proof.checkpoint.leaf_count != leaf_count {
            return Err(format!(
                "anchor head leaf_count mismatch: column={} checkpoint={}",
                leaf_count, custody_proof.checkpoint.leaf_count
            ));
        }
        AnchorHead::from_checkpoint(event_id, &custody_proof.checkpoint)
    }

    async fn check_anchor_head_fence(
        conn: &mut PgConnection,
        cfg: &AskCustodyConfig,
        expected: &AnchorFrontier,
    ) -> Result<HeadFenceCheck, String> {
        let head: Option<(
            String,
            i64,
            sqlx::types::chrono::DateTime<sqlx::types::chrono::Utc>,
            Option<serde_json::Value>,
        )> = sqlx::query_as(
            "SELECT event_id, leaf_count, anchored_at, custody_proof \
             FROM ask_proof_anchors \
             WHERE leaf_count IS NOT NULL \
             ORDER BY leaf_count DESC \
             LIMIT 1",
        )
        .fetch_optional(conn)
        .await
        .map_err(|e| e.to_string())?;

        let Some((event_id, leaf_count_raw, anchored_at, proof_val)) = head else {
            if expected.leaf_count == 0
                && expected.last_event_id.is_none()
                && expected.last_anchored_at.is_none()
            {
                return Ok(HeadFenceCheck::Matched);
            }
            return Ok(HeadFenceCheck::Diverged(AnchorFrontier::default()));
        };

        let leaf_count = u64::try_from(leaf_count_raw)
            .map_err(|_| format!("invalid negative anchor leaf_count: {leaf_count_raw}"))?;
        if leaf_count == 0 {
            return Err("anchor head leaf_count must be >= 1".into());
        }

        if expected.leaf_count == leaf_count
            && expected.last_event_id.as_deref() == Some(event_id.as_str())
            && expected.last_anchored_at == Some(anchored_at)
        {
            return Ok(HeadFenceCheck::Matched);
        }

        let proof_val = proof_val.ok_or_else(|| {
            "head anchor row missing custody_proof in production custody mode".to_string()
        })?;
        let proof: AskAnchorCustodyProof = serde_json::from_value(proof_val)
            .map_err(|e| format!("malformed head custody_proof JSON: {e}"))?;
        if proof.checkpoint.leaf_count != leaf_count {
            return Err(format!(
                "anchor head leaf_count mismatch: column={} checkpoint={}",
                leaf_count, proof.checkpoint.leaf_count
            ));
        }
        proof
            .checkpoint
            .verify(&proof.checkpoint.binding(), &cfg.trust)
            .map_err(|e| format!("head anchor custody verification failed: {}", e.0))?;
        let refreshed = AnchorFrontier::from_checkpoint(event_id, anchored_at, &proof.checkpoint)?;
        Ok(HeadFenceCheck::Diverged(refreshed))
    }

    async fn seal_event_from_head_off_tx(
        cfg: &Arc<AskCustodyConfig>,
        event: &VerifiedEvent,
        frontier: &AnchorFrontier,
        timeout: Duration,
    ) -> Result<(EvidenceEnvelope, AskAnchorCustodyProof), String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "system clock before unix epoch".to_string())?
            .as_secs();
        cfg.seal_event_from_peaks_async(event, frontier.leaf_count, &frontier.peaks, now, timeout)
            .await
    }

    async fn seal_batch_from_head_off_tx(
        cfg: &Arc<AskCustodyConfig>,
        events: &[VerifiedEvent],
        head: &MmrHead,
        timeout: Duration,
    ) -> Result<Vec<(EvidenceEnvelope, AskAnchorCustodyProof)>, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "system clock before unix epoch".to_string())?
            .as_secs();
        cfg.seal_batch_from_head_async(events, head, now, timeout)
            .await
    }

    /// Persist `proof` into `ask_verified_outbox` and, when custody is configured,
    /// synchronously seal and persist the custody proof into `ask_proof_anchors`
    /// using incremental O(1) head lookup + `advance_peaks`, without holding any
    /// PostgreSQL transaction across KMS, TSA, or Rekor calls.
    pub async fn record_and_seal(
        &self,
        proof: &CitationProof,
    ) -> Result<Option<AskAnchorCustodyProof>, String> {
        let event = VerifiedEvent::new(proof.clone());
        event.envelope()?;
        if event.proof.tenant_id.trim().is_empty() {
            return Err("tenant_id is required".into());
        }
        let payload = serde_json::to_value(&event).map_err(|e| e.to_string())?;
        let trace_ctx =
            serde_json::to_value(crate::telemetry::capture_context()).map_err(|e| e.to_string())?;

        // Step 1: Short transaction to persist outbox row.
        {
            let mut tx = self.pool.begin_tenant(&event.proof.tenant_id).await?;
            let outbox_res = sqlx::query(
                "INSERT INTO ask_verified_outbox(event_id,tenant_id,payload,trace_context,saga_state)
                VALUES($1,$2,$3,$4,'custody_committed') ON CONFLICT(event_id) DO UPDATE SET event_id=EXCLUDED.event_id
                WHERE ask_verified_outbox.payload=EXCLUDED.payload
                    AND ask_verified_outbox.tenant_id=EXCLUDED.tenant_id",
            )
            .bind(&event.event_id)
            .bind(&event.proof.tenant_id)
            .bind(&payload)
            .bind(&trace_ctx)
            .execute(tx.conn())
            .await
            .map_err(|e| e.to_string())?;
            if outbox_res.rows_affected() != 1 {
                return Err("event id bound to different payload".into());
            }
            tx.commit().await?;
        }

        let Some(ref cfg) = self.custody else {
            return Ok(None);
        };

        let mut expected_frontier = self.frontier.read().await.clone();
        let timeout = self.external_timeout;
        // Steps 2 & 3: Seal outside any DB transaction, then optimistically validate
        // the head row under the advisory lock and commit the anchor chain.
        for _ in 0..MAX_ANCHOR_COMMIT_RETRIES {
            let (envelope, mut custody_proof) =
                Self::seal_event_from_head_off_tx(cfg, &event, &expected_frontier, timeout).await?;
            if let Some(ref rekor) = self.rekor {
                let digest = AskCustodyConfig::checkpoint_sha256(&custody_proof.checkpoint);
                let witness = tokio::time::timeout(timeout, rekor.submit_digest(&digest))
                    .await
                    .map_err(|_| "Rekor checkpoint submission timed out".to_string())?
                    .map_err(|e| format!("Rekor checkpoint submission failed: {e}"))?;
                custody_proof.rekor_witness = Some(witness);
            }

            let next_leaf_count = expected_frontier
                .leaf_count
                .checked_add(1)
                .ok_or_else(|| "anchor leaf_count overflow".to_string())?;
            if custody_proof.checkpoint.leaf_count != next_leaf_count
                || custody_proof.checkpoint.peaks.len() != next_leaf_count.count_ones() as usize
            {
                return Err("sealed checkpoint violates strict sequential continuity".into());
            }
            let leaf_count_i64 = i64::try_from(next_leaf_count)
                .map_err(|_| "anchor leaf_count exceeds BIGINT range".to_string())?;

            let policy_hex = cfg.policy_digest.to_hex();
            let env_json = serde_json::to_value(&envelope).map_err(|e| e.to_string())?;
            let proof_json = serde_json::to_value(&custody_proof).map_err(|e| e.to_string())?;
            let epoch = custody_proof
                .epoch_proof
                .as_ref()
                .ok_or_else(|| "single-event seal missing epoch_proof".to_string())?;
            let batch_checkpoint_id = epoch.batch_checkpoint_id.clone();

            let mut tx = self.pool.begin_system().await?;
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext('ask_proof_anchors_chain'))")
                .execute(tx.conn())
                .await
                .map_err(|e| e.to_string())?;
            if let HeadFenceCheck::Diverged(refreshed) =
                Self::check_anchor_head_fence(tx.conn(), cfg, &expected_frontier).await?
            {
                // Anchor chain advanced concurrently while sealing; close tx before retrying I/O.
                drop(tx);
                self.update_cached_frontier(refreshed.clone()).await;
                expected_frontier = refreshed;
                continue;
            }
            let anchored_at: Option<(sqlx::types::chrono::DateTime<sqlx::types::chrono::Utc>,)> =
                sqlx::query_as(
                    "INSERT INTO ask_proof_anchors(\
                        event_id,payload,envelope,policy_digest,custody_proof,leaf_count,batch_checkpoint_id\
                     ) VALUES($1,$2,$3,$4,$5,$6,$7) \
                     ON CONFLICT(event_id) DO UPDATE SET event_id=EXCLUDED.event_id \
                     WHERE ask_proof_anchors.payload=EXCLUDED.payload \
                       AND ask_proof_anchors.envelope=EXCLUDED.envelope \
                       AND ask_proof_anchors.policy_digest=EXCLUDED.policy_digest \
                     RETURNING anchored_at",
                )
                .bind(&event.event_id)
                .bind(&payload)
                .bind(&env_json)
                .bind(&policy_hex)
                .bind(&proof_json)
                .bind(leaf_count_i64)
                .bind(&batch_checkpoint_id)
                .fetch_optional(tx.conn())
                .await
                .map_err(|e| e.to_string())?;
            let Some((anchored_at,)) = anchored_at else {
                return Err("anchor id collision".into());
            };
            let next_frontier = AnchorFrontier::from_checkpoint(
                event.event_id.clone(),
                anchored_at,
                &custody_proof.checkpoint,
            )?;
            tx.commit().await?;
            self.update_cached_frontier(next_frontier).await;
            self.graph.append_verified(envelope).await?;
            return Ok(Some(custody_proof));
        }

        Err("anchor chain contention exceeded optimistic retry limit".into())
    }

    pub async fn enqueue(&self, event: &VerifiedEvent) -> Result<(), String> {
        event.envelope()?;
        let payload = serde_json::to_value(event).map_err(|e| e.to_string())?;
        let trace_context =
            serde_json::to_value(crate::telemetry::capture_context()).map_err(|e| e.to_string())?;
        let mut tx = self.pool.begin_tenant(&event.proof.tenant_id).await?;
        let result = sqlx::query(
            "INSERT INTO ask_verified_outbox(event_id,tenant_id,payload,trace_context,saga_state)
            VALUES($1,$2,$3,$4,'custody_committed') ON CONFLICT(event_id) DO UPDATE SET event_id=EXCLUDED.event_id
            WHERE ask_verified_outbox.payload=EXCLUDED.payload
                AND ask_verified_outbox.tenant_id=EXCLUDED.tenant_id",
        )
        .bind(&event.event_id)
        .bind(&event.proof.tenant_id)
        .bind(payload)
        .bind(trace_context)
        .execute(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        if result.rows_affected() != 1 {
            return Err("event id bound to different payload".into());
        }
        tx.commit().await?;
        Ok(())
    }

    /// Atomically enqueue a verified event in `ask_verified_outbox` and persist
    /// its initial `pending` custody receipt row in `ask_custody_receipts`.
    /// Commits only local PostgreSQL writes and never waits on external KMS/TSA/Rekor RPCs.
    pub async fn enqueue_with_receipt(&self, event: &VerifiedEvent) -> Result<(), String> {
        self.enqueue_with_receipt_in_saga_state(event, None, SagaState::CustodyCommitted)
            .await
    }

    /// Enfileira atomicamente um evento verificado em `ask_verified_outbox` e seu recibo
    /// em `ask_custody_receipts` já com `saga_id` e `saga_state` explícitos (ex.:
    /// `SagaState::PendingCustody` antes da chamada externa `custody.commit`).
    pub async fn enqueue_with_receipt_saga(
        &self,
        event: &VerifiedEvent,
        saga_id: &str,
        initial_state: SagaState,
    ) -> Result<(), String> {
        self.enqueue_with_receipt_in_saga_state(event, Some(saga_id), initial_state)
            .await
    }

    async fn enqueue_with_receipt_in_saga_state(
        &self,
        event: &VerifiedEvent,
        saga_id: Option<&str>,
        initial_state: SagaState,
    ) -> Result<(), String> {
        let policy_digest = self.custody.as_ref().map(|c| c.policy_digest);
        let envelope = event.envelope_with_policy(policy_digest)?;
        if event.proof.tenant_id.trim().is_empty() {
            return Err("tenant_id is required".into());
        }
        let payload = serde_json::to_value(event).map_err(|e| e.to_string())?;
        let envelope_json = serde_json::to_value(&envelope).map_err(|e| e.to_string())?;
        let trace_ctx =
            serde_json::to_value(crate::telemetry::capture_context()).map_err(|e| e.to_string())?;

        let mut tx = self.pool.begin_tenant(&event.proof.tenant_id).await?;
        let outbox_res = sqlx::query(
            "INSERT INTO ask_verified_outbox(event_id,tenant_id,payload,trace_context,saga_id,saga_state)
             VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(event_id) DO UPDATE SET event_id=EXCLUDED.event_id
             WHERE ask_verified_outbox.payload=EXCLUDED.payload
               AND ask_verified_outbox.tenant_id=EXCLUDED.tenant_id",
        )
        .bind(&event.event_id)
        .bind(&event.proof.tenant_id)
        .bind(&payload)
        .bind(trace_ctx)
        .bind(saga_id)
        .bind(initial_state.as_str())
        .execute(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        if outbox_res.rows_affected() != 1 {
            return Err("event id bound to different payload".into());
        }

        let receipt_res = sqlx::query(
            "INSERT INTO ask_custody_receipts(receipt_id,tenant_id,status,record_digest_hex,payload,envelope)
             VALUES($1,$2,'pending',$3,$4,$5)
             ON CONFLICT(receipt_id) DO UPDATE SET receipt_id=EXCLUDED.receipt_id
             WHERE ask_custody_receipts.payload=EXCLUDED.payload
               AND ask_custody_receipts.tenant_id=EXCLUDED.tenant_id",
        )
        .bind(&event.event_id)
        .bind(&event.proof.tenant_id)
        .bind(event.proof.record_digest.to_hex())
        .bind(&payload)
        .bind(&envelope_json)
        .execute(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        if receipt_res.rows_affected() != 1 {
            return Err("custody receipt id bound to different payload".into());
        }

        tx.commit().await?;
        Ok(())
    }

    /// Claim one unpublished outbox row using a bounded lease, publish to Kafka
    /// outside any PostgreSQL transaction, and mark `published_at` in a second
    /// short transaction that verifies `claim_token`.
    #[tracing::instrument(skip_all, name = "arkhe.ask.proof.relay")]
    pub async fn relay_once(&self, publisher: &dyn EventPublisher) -> Result<bool, String> {
        self.relay_once_with_lease(publisher, DEFAULT_OUTBOX_LEASE_DURATION)
            .await
    }

    /// Reivindica um lote de até `max_batch_size` linhas não publicadas em `ask_verified_outbox`
    /// sob lease limitado em uma única transação PostgreSQL.
    ///
    /// Invariante de contrato: somente linhas em `saga_state = 'custody_committed'` são
    /// elegíveis para publicação no Kafka; linhas em `pending_custody`,
    /// `compensation_required` ou `compensated` nunca devem ser reivindicadas.
    pub async fn claim_next_pending_batch(
        &self,
        claim_token: &str,
        lease_duration: Duration,
        max_batch_size: usize,
    ) -> Result<Vec<ClaimedOutboxEvent>, String> {
        if max_batch_size == 0 {
            return Ok(Vec::new());
        }
        let lease_ms = lease_duration.as_millis().clamp(1, i64::MAX as u128) as i64;
        let limit = i64::try_from(max_batch_size).unwrap_or(i64::MAX);
        PgOutboxRelayBatchExecutor(self)
            .claim_next_pending_batch(CLAIM_NEXT_PENDING_BATCH_SQL, claim_token, lease_ms, limit)
            .await
    }

    /// Marca um lote de eventos previamente reivindicados como publicados em uma única
    /// transação PostgreSQL, verificando `claim_token` e `published_at IS NULL`.
    pub async fn mark_published_batch(
        &self,
        claim_token: &str,
        event_ids: &[String],
    ) -> Result<u64, String> {
        PgOutboxRelayBatchExecutor(self)
            .mark_published_batch(MARK_PUBLISHED_BATCH_SQL, claim_token, event_ids)
            .await
    }

    /// Libera o lease de um lote de eventos reivindicados em uma única transação PostgreSQL
    /// para permitir retentativa imediata após falha parcial ou total de publicação.
    pub async fn release_claim_batch(
        &self,
        claim_token: &str,
        event_ids: &[String],
    ) -> Result<u64, String> {
        PgOutboxRelayBatchExecutor(self)
            .release_claim_batch(RELEASE_CLAIM_BATCH_SQL, claim_token, event_ids)
            .await
    }

    /// Executa o relay em lote de até `max_batch_size` eventos usando o lease padrão.
    #[tracing::instrument(skip_all, name = "arkhe.ask.proof.relay_batch")]
    pub async fn relay_batch(
        &self,
        publisher: &dyn EventPublisher,
        max_batch_size: usize,
    ) -> Result<usize, String> {
        self.relay_batch_with_lease(publisher, DEFAULT_OUTBOX_LEASE_DURATION, max_batch_size)
            .await
    }

    /// Executa o relay em lote com duração de lease explícita: reivindica até `max_batch_size`
    /// eventos em 1 transação PostgreSQL, publica cada evento via `EventPublisher::publish`
    /// fora de qualquer transação SQL e confirma/libera leases em lote.
    #[tracing::instrument(skip_all, name = "arkhe.ask.proof.relay_batch")]
    pub async fn relay_batch_with_lease(
        &self,
        publisher: &dyn EventPublisher,
        lease_duration: Duration,
        max_batch_size: usize,
    ) -> Result<usize, String> {
        Self::relay_batch_with_lease_with_executor(
            &PgOutboxRelayBatchExecutor(self),
            publisher,
            lease_duration,
            max_batch_size,
        )
        .await
    }

    /// Executa a máquina de estados de relay em lote sobre um executor SQL injetável,
    /// garantindo publicação fora de transações PostgreSQL, ack em lote do prefixo publicado
    /// e liberação em lote dos leases restantes em caso de falha parcial ou total.
    pub async fn relay_batch_with_lease_with_executor(
        executor: &dyn OutboxRelayBatchSqlExecutor,
        publisher: &dyn EventPublisher,
        lease_duration: Duration,
        max_batch_size: usize,
    ) -> Result<usize, String> {
        if max_batch_size == 0 {
            return Ok(0);
        }
        let claim_token = uuid::Uuid::new_v4().to_string();
        let lease_ms = lease_duration.as_millis().clamp(1, i64::MAX as u128) as i64;
        let limit = i64::try_from(max_batch_size).unwrap_or(i64::MAX);

        // Passo 1: transação curta única para reivindicar até `max_batch_size` linhas elegíveis.
        let claimed = executor
            .claim_next_pending_batch(CLAIM_NEXT_PENDING_BATCH_SQL, &claim_token, lease_ms, limit)
            .await?;
        if claimed.is_empty() {
            return Ok(0);
        }

        // Passo 2: publicar sequencialmente no broker completamente fora de transações PostgreSQL.
        let mut published_ids: Vec<String> = Vec::with_capacity(claimed.len());
        let mut failed_or_remaining_ids: Vec<String> = Vec::new();
        let mut first_error: Option<String> = None;

        let mut iter = claimed.into_iter();
        while let Some(ClaimedOutboxEvent {
            event_id,
            payload,
            trace_context,
        }) = iter.next()
        {
            let parsed_event = serde_json::from_value::<VerifiedEvent>(payload)
                .map_err(|e| e.to_string())
                .and_then(|event| {
                    serde_json::from_value::<HashMap<String, String>>(trace_context)
                        .map_err(|e| e.to_string())
                        .map(|context| (event, context))
                });

            let (event, context) = match parsed_event {
                Ok(pair) => pair,
                Err(err) => {
                    failed_or_remaining_ids.push(event_id);
                    failed_or_remaining_ids.extend(iter.map(|row| row.event_id));
                    first_error = Some(err);
                    break;
                }
            };

            let span = tracing::info_span!(
                "arkhe.ask.proof.publish",
                otel.kind = "producer",
                messaging.system = "kafka"
            );
            crate::telemetry::restore_parent(&span, &context);
            let publish_res = tokio::time::timeout(
                Duration::from_secs(10),
                publisher.publish(&event).instrument(span),
            )
            .await
            .map_err(|_| "Kafka publish timed out".to_string())
            .and_then(|res| res);

            match publish_res {
                Ok(()) => published_ids.push(event_id),
                Err(err) => {
                    failed_or_remaining_ids.push(event_id);
                    failed_or_remaining_ids.extend(iter.map(|row| row.event_id));
                    first_error = Some(err);
                    break;
                }
            }
        }

        // Passo 3: confirmar em lote os eventos publicados e liberar leases dos não publicados.
        if let Some(err) = first_error {
            if !published_ids.is_empty() {
                match executor
                    .mark_published_batch(MARK_PUBLISHED_BATCH_SQL, &claim_token, &published_ids)
                    .await
                {
                    Ok(updated) if updated < published_ids.len() as u64 => {
                        tracing::warn!(
                            expected = published_ids.len(),
                            updated,
                            "lease de lote parcial do outbox foi reivindicado ou publicado antes do commit de ack"
                        );
                    }
                    Err(ack_err) => {
                        tracing::warn!(
                            published_count = published_ids.len(),
                            error = %ack_err,
                            "falha ao confirmar prefixo publicado após erro parcial no lote do outbox"
                        );
                    }
                    Ok(_) => {}
                }
            }
            if !failed_or_remaining_ids.is_empty() {
                if let Err(release_err) = executor
                    .release_claim_batch(
                        RELEASE_CLAIM_BATCH_SQL,
                        &claim_token,
                        &failed_or_remaining_ids,
                    )
                    .await
                {
                    tracing::warn!(
                        remaining_count = failed_or_remaining_ids.len(),
                        error = %release_err,
                        "falha ao liberar leases do lote do outbox após erro de publicação"
                    );
                }
            }
            return Err(err);
        }

        let updated = executor
            .mark_published_batch(MARK_PUBLISHED_BATCH_SQL, &claim_token, &published_ids)
            .await?;
        if updated < published_ids.len() as u64 {
            tracing::warn!(
                expected = published_ids.len(),
                updated,
                "lease de lote do outbox foi parcialmente reivindicado ou já publicado antes do commit de ack"
            );
        }
        Ok(published_ids.len())
    }

    /// Reivindica uma linha não publicada de `ask_verified_outbox` sob lease limitado.
    ///
    /// Invariante de contrato: somente linhas em [`SAGA_RELAY_ELIGIBLE_STATE`]
    /// (`saga_state = 'custody_committed'`) são elegíveis para publicação no Kafka;
    /// linhas em `pending_custody`, `compensation_required` ou `compensated` não devem
    /// ser reivindicadas para relay.
    pub async fn claim_next_pending(
        &self,
        claim_token: &str,
        lease_duration: Duration,
    ) -> Result<Option<ClaimedOutboxEvent>, String> {
        Ok(self
            .claim_next_pending_batch(claim_token, lease_duration, 1)
            .await?
            .into_iter()
            .next())
    }

    /// Lease-based outbox relay with a caller-specified lease duration.
    #[tracing::instrument(skip_all, name = "arkhe.ask.proof.relay")]
    pub async fn relay_once_with_lease(
        &self,
        publisher: &dyn EventPublisher,
        lease_duration: Duration,
    ) -> Result<bool, String> {
        Ok(self
            .relay_batch_with_lease(publisher, lease_duration, 1)
            .await?
            > 0)
    }

    async fn quarantine_and_advance_cursor(
        &self,
        entry: QuarantineRecord<'_>,
    ) -> Result<bool, String> {
        let headers_json = serialize_kafka_headers(&entry.record.record.headers);
        let mut tx = self.pool.begin_quarantine_worker().await?;
        sqlx::query("SELECT ask_quarantine_record($1, $2, $3, $4, $5, $6, $7, $8)")
            .bind(entry.topic)
            .bind(entry.partition)
            .bind(entry.record.offset)
            .bind(entry.record.record.key.as_deref())
            .bind(entry.record.record.value.as_deref())
            .bind(headers_json)
            .bind(entry.reason.as_str())
            .bind(entry.detail)
            .execute(tx.conn())
            .await
            .map_err(|e| e.to_string())?;
        let cursor_res = sqlx::query(
            "UPDATE ask_kafka_cursors SET next_offset = $2 \
             WHERE topic = $1 AND partition = $4 AND next_offset = $3",
        )
        .bind(entry.topic)
        .bind(entry.next_cursor)
        .bind(entry.expected_cursor)
        .bind(entry.partition)
        .execute(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        if cursor_res.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        tx.commit().await?;
        crate::telemetry::record_kafka_poison_pill(entry.reason.as_str());
        tracing::warn!(
            topic = %entry.topic,
            partition = entry.partition,
            kafka_offset = entry.record.offset,
            reason = entry.reason.as_str(),
            error = %entry.detail,
            "quarantined Kafka poison-pill record and advanced cursor"
        );
        Ok(true)
    }

    /// Seal a contiguous batch of valid outbox records into one epoch MMR checkpoint
    /// (when custody is configured) and commit all anchor rows plus the Kafka cursor
    /// atomically under a single `pg_advisory_xact_lock` transaction.
    async fn commit_batch_and_cursor(
        &self,
        topic: &str,
        partition: i32,
        entries: &[PendingBatchEntry],
        expected_cursor: i64,
        next_cursor: i64,
    ) -> Result<Option<Vec<EvidenceEnvelope>>, ConsumeRecordError> {
        if entries.is_empty() {
            return Ok(Some(Vec::new()));
        }

        let mut already_envelopes = Vec::new();
        let mut new_events = Vec::new();
        let mut new_payloads = Vec::new();
        for entry in entries {
            match &entry.candidate {
                BatchCandidate::AlreadyAnchored { envelope } => {
                    already_envelopes.push(envelope.clone());
                }
                BatchCandidate::New {
                    event,
                    payload_json,
                } => {
                    new_events.push(event.clone());
                    new_payloads.push(payload_json.clone());
                }
            }
        }

        // Fast path: all records in this batch were already anchored; advance cursor only.
        if new_events.is_empty() {
            let mut tx = self
                .pool
                .begin_system()
                .await
                .map_err(ConsumeRecordError::Transient)?;
            let cursor_res = sqlx::query(
                "UPDATE ask_kafka_cursors SET next_offset = $2 \
                 WHERE topic = $1 AND partition = $3 AND next_offset = $4",
            )
            .bind(topic)
            .bind(next_cursor)
            .bind(partition)
            .bind(expected_cursor)
            .execute(tx.conn())
            .await
            .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;
            if cursor_res.rows_affected() == 0 {
                tx.rollback().await.map_err(ConsumeRecordError::Transient)?;
                return Ok(None);
            }
            tx.commit().await.map_err(ConsumeRecordError::Transient)?;
            return Ok(Some(already_envelopes));
        }

        // Plain mode (no production custody configured): batch-insert envelopes and advance cursor.
        let Some(ref cfg) = self.custody else {
            let mut tx = self
                .pool
                .begin_system()
                .await
                .map_err(ConsumeRecordError::Transient)?;
            let mut all_envelopes = already_envelopes;
            let mut executor = PgTxAnchorBatchExecutor(tx.conn());
            let inserted_envelopes = Self::insert_plain_anchors_batch_with_executor(
                &mut executor,
                &new_events,
                &new_payloads,
            )
            .await?;
            all_envelopes.extend(inserted_envelopes);
            let cursor_res = sqlx::query(
                "UPDATE ask_kafka_cursors SET next_offset = $2 \
                 WHERE topic = $1 AND partition = $3 AND next_offset = $4",
            )
            .bind(topic)
            .bind(next_cursor)
            .bind(partition)
            .bind(expected_cursor)
            .execute(tx.conn())
            .await
            .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;
            if cursor_res.rows_affected() == 0 {
                tx.rollback().await.map_err(ConsumeRecordError::Transient)?;
                return Ok(None);
            }
            tx.commit().await.map_err(ConsumeRecordError::Transient)?;
            return Ok(Some(all_envelopes));
        };

        // Custody mode: snapshot the cached MMR peak frontier, seal ONE epoch checkpoint off-tx,
        // and validate the head fence + commit all batch rows + cursor under a single pg_advisory_xact_lock.
        let mut expected_frontier = self.frontier.read().await.clone();

        let policy_hex = cfg.policy_digest.to_hex();
        for _ in 0..MAX_ANCHOR_COMMIT_RETRIES {
            let expected_head = expected_frontier.to_mmr_head();
            let mut sealed_batch = Self::seal_batch_from_head_off_tx(
                cfg,
                &new_events,
                &expected_head,
                self.external_timeout,
            )
            .await
            .map_err(ConsumeRecordError::Transient)?;

            if let Some(ref rekor) = self.rekor {
                if let Some((_, first_proof)) = sealed_batch.first() {
                    let digest = AskCustodyConfig::checkpoint_sha256(&first_proof.checkpoint);
                    let witness =
                        tokio::time::timeout(self.external_timeout, rekor.submit_digest(&digest))
                            .await
                            .map_err(|_| {
                                ConsumeRecordError::Transient(
                                    "Rekor checkpoint submission timed out".into(),
                                )
                            })?
                            .map_err(|e| {
                                ConsumeRecordError::Transient(format!(
                                    "Rekor checkpoint submission failed: {e}"
                                ))
                            })?;
                    for (_, proof) in &mut sealed_batch {
                        proof.rekor_witness = Some(witness.clone());
                    }
                }
            }

            let mut tx = self
                .pool
                .begin_system()
                .await
                .map_err(ConsumeRecordError::Transient)?;
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext('ask_proof_anchors_chain'))")
                .execute(tx.conn())
                .await
                .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;
            if let HeadFenceCheck::Diverged(refreshed) =
                Self::check_anchor_head_fence(tx.conn(), cfg, &expected_frontier)
                    .await
                    .map_err(ConsumeRecordError::Transient)?
            {
                // Anchor chain advanced concurrently while sealing; drop tx before re-sealing off-tx.
                drop(tx);
                self.update_cached_frontier(refreshed.clone()).await;
                expected_frontier = refreshed;
                continue;
            }

            let mut all_envelopes = already_envelopes.clone();
            let mut executor = PgTxAnchorBatchExecutor(tx.conn());
            let (inserted_envelopes, committed_frontier) =
                Self::insert_custody_anchors_batch_with_executor(
                    &mut executor,
                    &policy_hex,
                    &new_events,
                    &new_payloads,
                    sealed_batch,
                )
                .await?;
            all_envelopes.extend(inserted_envelopes);

            let cursor_res = sqlx::query(
                "UPDATE ask_kafka_cursors SET next_offset = $2 \
                 WHERE topic = $1 AND partition = $3 AND next_offset = $4",
            )
            .bind(topic)
            .bind(next_cursor)
            .bind(partition)
            .bind(expected_cursor)
            .execute(tx.conn())
            .await
            .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;
            if cursor_res.rows_affected() == 0 {
                tx.rollback().await.map_err(ConsumeRecordError::Transient)?;
                return Ok(None);
            }
            tx.commit().await.map_err(ConsumeRecordError::Transient)?;
            if let Some(updated_frontier) = committed_frontier {
                self.update_cached_frontier(updated_frontier).await;
            }
            return Ok(Some(all_envelopes));
        }

        Err(ConsumeRecordError::Transient(
            "anchor chain contention exceeded optimistic retry limit".into(),
        ))
    }

    /// Selagem e persistência em lote de eventos verificados sob um único cursor Kafka,
    /// exercitando diretamente o caminho de commit em lote (`UNNEST` no modo custody).
    pub async fn commit_verified_batch_and_cursor(
        &self,
        topic: &str,
        partition: i32,
        events: &[VerifiedEvent],
        expected_cursor: i64,
        next_cursor: i64,
    ) -> Result<Option<Vec<EvidenceEnvelope>>, ConsumeRecordError> {
        let mut entries = Vec::with_capacity(events.len());
        for (idx, event) in events.iter().enumerate() {
            let payload_json = serde_json::to_value(event)
                .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;
            let offset = expected_cursor
                .checked_add((idx + 1) as i64)
                .ok_or_else(|| ConsumeRecordError::Transient("cursor offset overflow".into()))?;
            entries.push(PendingBatchEntry {
                candidate: BatchCandidate::New {
                    event: event.clone(),
                    payload_json,
                },
                next_offset: offset,
            });
        }
        self.commit_batch_and_cursor(topic, partition, &entries, expected_cursor, next_cursor)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn flush_pending_batch(
        &self,
        topic: &str,
        partition: i32,
        pending_batch: &mut Vec<PendingBatchEntry>,
        prepared_lookup: &mut PreparedBatchLookup,
        current_offset: &mut i64,
        processed: &mut usize,
    ) -> Result<bool, ConsumeRecordError> {
        if pending_batch.is_empty() {
            return Ok(true);
        }
        let next_cursor = pending_batch
            .last()
            .expect("non-empty pending_batch")
            .next_offset;
        let batch_len = pending_batch.len();
        let mut already_count = 0usize;
        let mut new_committed_meta = Vec::new();
        for entry in pending_batch.iter() {
            match &entry.candidate {
                BatchCandidate::AlreadyAnchored { .. } => {
                    already_count += 1;
                }
                BatchCandidate::New {
                    event,
                    payload_json,
                } => {
                    new_committed_meta.push((
                        event.proof.tenant_id.clone(),
                        event.event_id.clone(),
                        payload_json.clone(),
                    ));
                }
            }
        }
        let committed = self
            .commit_batch_and_cursor(
                topic,
                partition,
                pending_batch,
                *current_offset,
                next_cursor,
            )
            .await?;
        pending_batch.clear();
        match committed {
            Some(envelopes) => {
                let policy_hex = self.custody.as_ref().map(|cfg| cfg.policy_digest.to_hex());
                if policy_hex.is_some() {
                    for ((tenant_id, event_id, payload_json), envelope) in new_committed_meta
                        .into_iter()
                        .zip(envelopes.iter().skip(already_count))
                    {
                        if let Ok(env_json) = serde_json::to_value(envelope) {
                            prepared_lookup.record_committed_anchor(
                                &tenant_id,
                                event_id,
                                payload_json,
                                env_json,
                                policy_hex.clone(),
                            );
                        }
                    }
                }
                for envelope in envelopes {
                    self.graph
                        .append_verified(envelope)
                        .await
                        .map_err(ConsumeRecordError::Transient)?;
                }
                *current_offset = next_cursor;
                *processed += batch_len;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Consume up to `self.max_batch_size` contiguous Kafka records per partition
    /// without holding database locks across broker RPCs, DLQ publication, or
    /// external custody sealing.
    ///
    /// Retention gaps (`offset < earliest`) fail closed and halt consumption.
    /// Permanent poison-pill records flush any preceding valid batch, publish to
    /// `<topic>.dlq` off-transaction, and quarantine atomically in
    /// `ask_kafka_quarantine` alongside the cursor advance so valid records
    /// behind them resume batching on the next offset.
    #[tracing::instrument(skip_all, name = "arkhe.ask.proof.poll")]
    pub async fn consume_once(&self, bus: &KafkaBus) -> Result<usize, String> {
        self.consume_once_batch_with_dlq(bus, bus, self.max_batch_size)
            .await
    }

    /// Consume up to `max_batch_size` contiguous Kafka records per partition,
    /// routing poison pills to `bus` as `<topic>.dlq`.
    #[tracing::instrument(skip_all, name = "arkhe.ask.proof.poll")]
    pub async fn consume_once_batch(
        &self,
        bus: &KafkaBus,
        max_batch_size: usize,
    ) -> Result<usize, String> {
        self.consume_once_batch_with_dlq(bus, bus, max_batch_size)
            .await
    }

    /// Consume up to `self.max_batch_size` contiguous Kafka records per partition
    /// with a caller-supplied [`DlqPublisher`].
    #[tracing::instrument(skip_all, name = "arkhe.ask.proof.poll")]
    pub async fn consume_once_with_dlq(
        &self,
        bus: &KafkaBus,
        dlq: &dyn DlqPublisher,
    ) -> Result<usize, String> {
        self.consume_once_batch_with_dlq(bus, dlq, self.max_batch_size)
            .await
    }

    /// Multi-partition batched Kafka consumer with explicit `max_batch_size` and
    /// injectable [`DlqPublisher`].
    #[tracing::instrument(skip_all, name = "arkhe.ask.proof.poll")]
    pub async fn consume_once_batch_with_dlq(
        &self,
        bus: &KafkaBus,
        dlq: &dyn DlqPublisher,
        max_batch_size: usize,
    ) -> Result<usize, String> {
        let batch_cap = max_batch_size.max(1);
        let mut total_processed = 0usize;
        let mut total_lag = 0u64;
        let mut quarantined_any = false;

        // Step 1: Consolidate cursor initialization and reads for all partitions into 1 UNNEST
        // transaction with fail-closed validation (no FOR UPDATE across Kafka I/O).
        let partition_ids: Vec<i32> = bus.partitions.keys().copied().collect();
        let cursors = self
            .ensure_and_fetch_topic_cursors(&bus.topic, &partition_ids)
            .await?;

        // Step 2: Parallel Kafka broker prefetch (`OffsetAt::Earliest` + `fetch_records`)
        // completely outside any database transaction, bounded by `Semaphore` and returned
        // in deterministic `partition_id` order.
        let prefetched_partitions = prefetch_partition_batches(
            &bus.partitions,
            &cursors,
            DEFAULT_KAFKA_OFFSET_LAG_TIMEOUT,
            DEFAULT_KAFKA_OFFSET_LAG_CONCURRENCY,
        )
        .await?;

        // Step 3: Deterministic per-partition processing, candidate preparation, DLQ, and cursor commit.
        for prefetched in prefetched_partitions {
            let partition_id = prefetched.partition_id;
            let mut current_offset = prefetched.current_offset;
            let earliest = prefetched.earliest_offset;
            if current_offset < earliest {
                tracing::error!(
                    topic = %bus.topic,
                    partition = partition_id,
                    cursor_offset = current_offset,
                    earliest_offset = earliest,
                    "Kafka retention gap detected; halting consumption until manual replay"
                );
                return Err("Kafka retention gap; manual replay required".into());
            }
            let records = prefetched.records;
            let high_watermark = prefetched.high_watermark;

            let batch_records = &records[..records.len().min(batch_cap)];
            let parsed_records: Vec<Result<VerifiedEvent, ConsumeRecordError>> =
                batch_records.iter().map(parse_kafka_record).collect();
            let policy_digest = self.custody.as_ref().map(|c| c.policy_digest);
            let mut prepare_executor = PgPoolBatchPrepareExecutor(&self.pool);
            let mut prepared_lookup = Self::preload_batch_lookup_refs_with_executor(
                &mut prepare_executor,
                parsed_records.iter().filter_map(|res| res.as_ref().ok()),
                policy_digest.is_some(),
            )
            .await
            .map_err(|err| match err {
                ConsumeRecordError::Transient(msg)
                | ConsumeRecordError::Permanent { detail: msg, .. } => msg,
            })?;

            let mut pending_batch: Vec<PendingBatchEntry> = Vec::with_capacity(batch_records.len());
            let mut seen_in_batch: HashMap<String, serde_json::Value> = HashMap::new();
            let mut cursor_contested = false;

            for (record, parsed_event) in batch_records.iter().zip(parsed_records) {
                let next_offset = record
                    .offset
                    .checked_add(1)
                    .ok_or("Kafka offset overflow")?;

                let candidate_res: Result<BatchCandidate, ConsumeRecordError> = match parsed_event {
                    Ok(event) => {
                        let context: HashMap<String, String> = record
                            .record
                            .headers
                            .iter()
                            .filter(|(k, v)| {
                                matches!(k.as_str(), "traceparent" | "tracestate") && v.len() <= 512
                            })
                            .filter_map(|(k, v)| {
                                String::from_utf8(v.clone()).ok().map(|v| (k.clone(), v))
                            })
                            .collect();
                        let consumer = tracing::info_span!(
                            "arkhe.ask.proof.consume",
                            otel.kind = "consumer",
                            messaging.system = "kafka"
                        );
                        crate::telemetry::restore_parent(&consumer, &context);
                        let anchor =
                            tracing::info_span!(parent: &consumer, "arkhe.ask.proof.anchor");
                        let candidate = anchor.in_scope(|| {
                            Self::prepare_batch_candidate_from_lookup(
                                event,
                                &prepared_lookup,
                                policy_digest,
                            )
                        });
                        match candidate {
                            Ok(BatchCandidate::New {
                                event,
                                payload_json,
                            }) => {
                                if let Some(prev_payload) = seen_in_batch.get(&event.event_id) {
                                    if prev_payload != &payload_json {
                                        Err(ConsumeRecordError::Permanent {
                                            reason: PoisonPillReason::AnchorCollision,
                                            detail: "anchor id collision".into(),
                                        })
                                    } else {
                                        event
                                            .envelope_with_policy(policy_digest)
                                            .map(|envelope| BatchCandidate::AlreadyAnchored {
                                                envelope,
                                            })
                                            .map_err(|e| ConsumeRecordError::Permanent {
                                                reason: PoisonPillReason::InvalidEvent,
                                                detail: e,
                                            })
                                    }
                                } else {
                                    seen_in_batch
                                        .insert(event.event_id.clone(), payload_json.clone());
                                    Ok(BatchCandidate::New {
                                        event,
                                        payload_json,
                                    })
                                }
                            }
                            other => other,
                        }
                    }
                    Err(err) => Err(err),
                };

                match candidate_res {
                    Ok(candidate) => {
                        pending_batch.push(PendingBatchEntry {
                            candidate,
                            next_offset,
                        });
                    }
                    Err(ConsumeRecordError::Permanent { reason, detail }) => {
                        // Commit valid events preceding the poison pill before quarantining it.
                        let flushed = match self
                            .flush_pending_batch(
                                &bus.topic,
                                partition_id,
                                &mut pending_batch,
                                &mut prepared_lookup,
                                &mut current_offset,
                                &mut total_processed,
                            )
                            .await
                        {
                            Ok(v) => v,
                            Err(ConsumeRecordError::Transient(err)) => return Err(err),
                            Err(ConsumeRecordError::Permanent { detail, .. }) => {
                                return Err(detail)
                            }
                        };
                        if !flushed {
                            cursor_contested = true;
                            break;
                        }

                        // Publish poison pill to DLQ completely outside any DB transaction.
                        // If DLQ publication fails, return Err without advancing the cursor.
                        let dlq_reason = reason.dlq_reason();
                        dlq.publish_dlq(
                            partition_id,
                            record.offset,
                            dlq_reason,
                            record.record.key.clone(),
                            record.record.value.clone(),
                        )
                        .await?;
                        crate::telemetry::record_kafka_dlq_published(dlq_reason);

                        let advanced = self
                            .quarantine_and_advance_cursor(QuarantineRecord {
                                topic: &bus.topic,
                                partition: partition_id,
                                record,
                                expected_cursor: current_offset,
                                next_cursor: next_offset,
                                reason,
                                detail: &detail,
                            })
                            .await?;
                        if !advanced {
                            cursor_contested = true;
                            break;
                        }
                        quarantined_any = true;
                        current_offset = next_offset;
                        total_processed += 1;
                    }
                    Err(ConsumeRecordError::Transient(err)) => {
                        return Err(err);
                    }
                }
            }

            if !cursor_contested {
                match self
                    .flush_pending_batch(
                        &bus.topic,
                        partition_id,
                        &mut pending_batch,
                        &mut prepared_lookup,
                        &mut current_offset,
                        &mut total_processed,
                    )
                    .await
                {
                    Ok(_) => {}
                    Err(ConsumeRecordError::Transient(err)) => return Err(err),
                    Err(ConsumeRecordError::Permanent { detail, .. }) => return Err(detail),
                }
            }

            let part_lag = high_watermark.saturating_sub(current_offset).max(0) as u64;
            crate::telemetry::record_kafka_partition_offset_lag(partition_id, part_lag);
            total_lag = total_lag.saturating_add(part_lag);
        }

        crate::telemetry::record_kafka_consumer_offset_lag(total_lag);
        if quarantined_any {
            if let Ok(q_rows) = self.quarantine_row_count().await {
                crate::telemetry::record_kafka_quarantine_rows(q_rows);
            }
        }
        Ok(total_processed)
    }

    /// Compute aggregate and per-partition non-negative offset lag across all partitions.
    ///
    /// Reads all durable topic cursors in a single `ask_kafka_cursors` transaction and
    /// fans out per-partition `OffsetAt::Latest` RPCs concurrently with bounded concurrency.
    pub async fn kafka_offset_lag(&self, bus: &KafkaBus) -> Result<u64, String> {
        compute_kafka_offset_lag(
            self,
            &bus.topic,
            &bus.partitions,
            DEFAULT_KAFKA_OFFSET_LAG_TIMEOUT,
            DEFAULT_KAFKA_OFFSET_LAG_CONCURRENCY,
        )
        .await
    }
}

#[async_trait]
impl ProofJournal for PgProofJournal {
    async fn record(&self, proof: &CitationProof) -> Result<String, String> {
        let event = VerifiedEvent::deterministic(proof.clone());
        let receipt_id = event.event_id.clone();
        self.enqueue_with_receipt(&event).await?;
        Ok(receipt_id)
    }

    async fn record_with_custody(
        &self,
        proof: &CitationProof,
    ) -> Result<Option<AskAnchorCustodyProof>, String> {
        self.record(proof).await?;
        Ok(None)
    }

    async fn record_pending_saga_with_receipt(
        &self,
        proof: &CitationProof,
        saga_id: &str,
    ) -> Result<(String, Option<AskAnchorCustodyProof>), String> {
        let event = VerifiedEvent::deterministic(proof.clone());
        let receipt_id = event.event_id.clone();
        self.enqueue_with_receipt_saga(&event, saga_id, SagaState::PendingCustody)
            .await?;
        Ok((receipt_id, None))
    }

    async fn record_saga_transition(
        &self,
        tenant_id: &str,
        event_id: &str,
        saga_id: &str,
        state: SagaState,
        custody_receipt_id: Option<&str>,
        compensation_reason: Option<&str>,
    ) -> Result<(), String> {
        let mut tx = self.pool.begin_tenant(tenant_id).await?;
        let res = sqlx::query(
            "UPDATE ask_verified_outbox \
             SET saga_id = $3, \
                 saga_state = $4, \
                 custody_receipt_id = COALESCE($5, custody_receipt_id), \
                 compensation_reason = COALESCE($6, compensation_reason) \
             WHERE tenant_id = $1 AND event_id = $2",
        )
        .bind(tenant_id)
        .bind(event_id)
        .bind(saga_id)
        .bind(state.as_str())
        .bind(custody_receipt_id)
        .bind(compensation_reason)
        .execute(tx.conn())
        .await
        .map_err(|e| format!("falha ao atualizar estado Saga no outbox: {e}"))?;
        if res.rows_affected() != 1 {
            return Err(format!(
                "evento de outbox não encontrado para atualização Saga: {event_id}"
            ));
        }
        tx.commit().await?;
        Ok(())
    }
}

/// Consulta SQL vetorizada para pré-carregar admissão de eventos em `ask_verified_outbox` por tenant.
pub const SELECT_OUTBOX_BATCH_SQL: &str =
    "SELECT event_id, tenant_id, payload FROM ask_verified_outbox WHERE event_id = ANY($1::text[])";

/// Consulta SQL vetorizada para pré-carregar âncoras existentes em `ask_proof_anchors` no modo custódia.
pub const SELECT_PROOF_ANCHORS_BATCH_SQL: &str =
    "SELECT event_id, payload, envelope, policy_digest \
     FROM ask_proof_anchors WHERE event_id = ANY($1::text[])";

/// Linha retornada pelo pré-carregamento em lote de `ask_verified_outbox`.
pub type OutboxBatchLookupRow = (String, String, serde_json::Value);

/// Linha retornada pelo pré-carregamento em lote de `ask_proof_anchors`.
pub type ProofAnchorBatchLookupRow = (String, serde_json::Value, serde_json::Value, Option<String>);

/// Cache em memória do pré-carregamento em lote de `ask_verified_outbox` e `ask_proof_anchors`,
/// indexado por `(tenant_id, event_id)`.
#[derive(Debug, Default, Clone)]
pub struct PreparedBatchLookup {
    outbox: HashMap<(String, String), (String, serde_json::Value)>,
    anchors: HashMap<(String, String), (serde_json::Value, serde_json::Value, Option<String>)>,
}

impl PreparedBatchLookup {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_outbox_rows(&mut self, tenant_id: &str, rows: Vec<OutboxBatchLookupRow>) {
        for (event_id, row_tenant_id, payload) in rows {
            self.outbox
                .insert((tenant_id.to_owned(), event_id), (row_tenant_id, payload));
        }
    }

    pub fn insert_anchor_rows(&mut self, tenant_id: &str, rows: Vec<ProofAnchorBatchLookupRow>) {
        for (event_id, payload, envelope, policy_digest) in rows {
            self.anchors.insert(
                (tenant_id.to_owned(), event_id),
                (payload, envelope, policy_digest),
            );
        }
    }

    pub fn record_committed_anchor(
        &mut self,
        tenant_id: &str,
        event_id: String,
        payload: serde_json::Value,
        envelope: serde_json::Value,
        policy_digest: Option<String>,
    ) {
        self.anchors.insert(
            (tenant_id.to_owned(), event_id),
            (payload, envelope, policy_digest),
        );
    }

    pub fn get_outbox(
        &self,
        tenant_id: &str,
        event_id: &str,
    ) -> Option<&(String, serde_json::Value)> {
        self.outbox
            .get(&(tenant_id.to_owned(), event_id.to_owned()))
    }

    pub fn get_anchor(
        &self,
        tenant_id: &str,
        event_id: &str,
    ) -> Option<&(serde_json::Value, serde_json::Value, Option<String>)> {
        self.anchors
            .get(&(tenant_id.to_owned(), event_id.to_owned()))
    }

    pub fn outbox_len(&self) -> usize {
        self.outbox.len()
    }

    pub fn anchors_len(&self) -> usize {
        self.anchors.len()
    }
}

/// Contrato de execução SQL para pré-carregamento em lote de admissão de outbox
/// e âncoras existentes por tenant único via `WHERE event_id = ANY($1::text[])`.
#[async_trait]
pub trait BatchPrepareSqlExecutor: Send {
    /// Executa o pré-carregamento para um único `tenant_id` em uma única transação RLS
    /// (`begin_tenant`), disparando 1 query (`outbox_sql`) em modo simples ou 2 queries
    /// (`outbox_sql` + `anchors_sql`) em modo custódia.
    async fn fetch_tenant_prepare_batch(
        &mut self,
        tenant_id: &str,
        outbox_sql: &'static str,
        anchors_sql: Option<&'static str>,
        event_ids: &[String],
    ) -> Result<(Vec<OutboxBatchLookupRow>, Vec<ProofAnchorBatchLookupRow>), String>;
}

struct PgPoolBatchPrepareExecutor<'a>(&'a RlsPool);

#[async_trait]
impl BatchPrepareSqlExecutor for PgPoolBatchPrepareExecutor<'_> {
    async fn fetch_tenant_prepare_batch(
        &mut self,
        tenant_id: &str,
        outbox_sql: &'static str,
        anchors_sql: Option<&'static str>,
        event_ids: &[String],
    ) -> Result<(Vec<OutboxBatchLookupRow>, Vec<ProofAnchorBatchLookupRow>), String> {
        let mut tx = self.0.begin_tenant(tenant_id).await?;
        let outbox_rows: Vec<OutboxBatchLookupRow> = sqlx::query_as(outbox_sql)
            .bind(event_ids)
            .fetch_all(tx.conn())
            .await
            .map_err(|e| e.to_string())?;
        let anchor_rows: Vec<ProofAnchorBatchLookupRow> = if let Some(sql) = anchors_sql {
            sqlx::query_as(sql)
                .bind(event_ids)
                .fetch_all(tx.conn())
                .await
                .map_err(|e| e.to_string())?
        } else {
            Vec::new()
        };
        tx.commit().await?;
        Ok((outbox_rows, anchor_rows))
    }
}

impl PgProofJournal {
    async fn preload_batch_lookup_refs_with_executor<'a>(
        executor: &mut dyn BatchPrepareSqlExecutor,
        events: impl IntoIterator<Item = &'a VerifiedEvent>,
        include_anchors: bool,
    ) -> Result<PreparedBatchLookup, ConsumeRecordError> {
        let mut grouped: BTreeMap<&'a str, (Vec<String>, HashSet<&'a str>)> = BTreeMap::new();
        for event in events {
            let entry = grouped
                .entry(event.proof.tenant_id.as_str())
                .or_insert_with(|| (Vec::new(), HashSet::new()));
            if entry.1.insert(event.event_id.as_str()) {
                entry.0.push(event.event_id.clone());
            }
        }

        let anchors_sql = include_anchors.then_some(SELECT_PROOF_ANCHORS_BATCH_SQL);
        let mut lookup = PreparedBatchLookup::new();
        for (tenant_id, (event_ids, _)) in grouped {
            let (outbox_rows, anchor_rows) = executor
                .fetch_tenant_prepare_batch(
                    tenant_id,
                    SELECT_OUTBOX_BATCH_SQL,
                    anchors_sql,
                    &event_ids,
                )
                .await
                .map_err(ConsumeRecordError::Transient)?;
            lookup.insert_outbox_rows(tenant_id, outbox_rows);
            lookup.insert_anchor_rows(tenant_id, anchor_rows);
        }
        Ok(lookup)
    }

    /// Pré-carrega em lote registros de `ask_verified_outbox` (e `ask_proof_anchors` no modo
    /// custódia) abrindo exatamente 1 transação `begin_tenant` por `tenant_id` único via `ANY($1)`.
    pub async fn preload_batch_lookup_with_executor(
        executor: &mut dyn BatchPrepareSqlExecutor,
        events: &[VerifiedEvent],
        include_anchors: bool,
    ) -> Result<PreparedBatchLookup, ConsumeRecordError> {
        Self::preload_batch_lookup_refs_with_executor(executor, events.iter(), include_anchors)
            .await
    }

    /// Resolve um único candidato de lote em memória a partir do [`PreparedBatchLookup`],
    /// preservando estritamente a semântica fail-closed (`UnadmittedEvent`, `AnchorCollision`,
    /// `AlreadyAnchored`, `InvalidEvent`).
    pub fn prepare_batch_candidate_from_lookup(
        event: VerifiedEvent,
        lookup: &PreparedBatchLookup,
        policy_digest: Option<Digest32>,
    ) -> Result<BatchCandidate, ConsumeRecordError> {
        let value = serde_json::to_value(&event)
            .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;

        let expected = lookup.get_outbox(&event.proof.tenant_id, &event.event_id);
        if expected.map(|(tenant_id, payload)| (tenant_id.as_str(), payload))
            != Some((event.proof.tenant_id.as_str(), &value))
        {
            return Err(ConsumeRecordError::Permanent {
                reason: PoisonPillReason::UnadmittedEvent,
                detail: "Kafka event is not admitted by the verified outbox".into(),
            });
        }

        if let Some(policy_digest) = policy_digest {
            if let Some((stored_payload, stored_env, stored_policy)) =
                lookup.get_anchor(&event.proof.tenant_id, &event.event_id)
            {
                let policy_hex = policy_digest.to_hex();
                if stored_payload != &value || stored_policy.as_deref() != Some(policy_hex.as_str())
                {
                    return Err(ConsumeRecordError::Permanent {
                        reason: PoisonPillReason::AnchorCollision,
                        detail: "anchor id collision".into(),
                    });
                }
                let envelope: EvidenceEnvelope = serde_json::from_value(stored_env.clone())
                    .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;
                return Ok(BatchCandidate::AlreadyAnchored { envelope });
            }
        }

        // Valida a construção do envelope antecipadamente para quarentena limpa de eventos inválidos.
        event
            .envelope_with_policy(policy_digest)
            .map_err(|e| ConsumeRecordError::Permanent {
                reason: PoisonPillReason::InvalidEvent,
                detail: e,
            })?;

        Ok(BatchCandidate::New {
            event,
            payload_json: value,
        })
    }

    /// Pré-carrega em lote por tenant único e classifica todos os eventos preservando a ordem
    /// original dos registros Kafka.
    pub async fn prepare_batch_candidates_with_executor(
        executor: &mut dyn BatchPrepareSqlExecutor,
        events: Vec<VerifiedEvent>,
        policy_digest: Option<Digest32>,
    ) -> Result<Vec<Result<BatchCandidate, ConsumeRecordError>>, ConsumeRecordError> {
        let lookup =
            Self::preload_batch_lookup_with_executor(executor, &events, policy_digest.is_some())
                .await?;
        Ok(events
            .into_iter()
            .map(|event| Self::prepare_batch_candidate_from_lookup(event, &lookup, policy_digest))
            .collect())
    }
}

/// Linha retornada pela inserção em lote em `ask_proof_anchors`.
pub type AnchoredEventRow = (
    String,
    sqlx::types::chrono::DateTime<sqlx::types::chrono::Utc>,
);

/// Consulta SQL em lote para ancoragem de provas em modo simples em uma única instrução `UNNEST`.
pub const INSERT_PLAIN_ANCHORS_BATCH_SQL: &str =
    "INSERT INTO ask_proof_anchors(event_id, payload, envelope) \
     SELECT u.event_id, u.payload, u.envelope \
     FROM UNNEST($1::text[], $2::jsonb[], $3::jsonb[]) AS u(event_id, payload, envelope) \
     ON CONFLICT(event_id) DO UPDATE SET event_id = EXCLUDED.event_id \
     WHERE ask_proof_anchors.payload = EXCLUDED.payload \
       AND ask_proof_anchors.envelope = EXCLUDED.envelope \
     RETURNING event_id, anchored_at";

/// Contrato de execução SQL para inserção em lote de âncoras de prova em `ask_proof_anchors`.
#[async_trait]
pub trait AnchorBatchSqlExecutor: Send {
    async fn execute_insert_plain_anchors_batch(
        &mut self,
        sql: &'static str,
        event_ids: &[String],
        payloads: &[serde_json::Value],
        envelopes: &[serde_json::Value],
    ) -> Result<Vec<AnchoredEventRow>, String>;

    #[allow(clippy::too_many_arguments)]
    async fn execute_insert_custody_anchors_batch(
        &mut self,
        sql: &'static str,
        policy_digest: &str,
        event_ids: &[String],
        payloads: &[serde_json::Value],
        envelopes: &[serde_json::Value],
        custody_proofs: &[serde_json::Value],
        leaf_counts: &[i64],
        batch_checkpoint_ids: &[String],
    ) -> Result<Vec<AnchoredEventRow>, String>;
}

struct PgTxAnchorBatchExecutor<'a>(&'a mut sqlx::PgConnection);

#[async_trait]
impl AnchorBatchSqlExecutor for PgTxAnchorBatchExecutor<'_> {
    async fn execute_insert_plain_anchors_batch(
        &mut self,
        sql: &'static str,
        event_ids: &[String],
        payloads: &[serde_json::Value],
        envelopes: &[serde_json::Value],
    ) -> Result<Vec<AnchoredEventRow>, String> {
        sqlx::query_as(sql)
            .bind(event_ids)
            .bind(payloads)
            .bind(envelopes)
            .fetch_all(&mut *self.0)
            .await
            .map_err(|e| e.to_string())
    }

    async fn execute_insert_custody_anchors_batch(
        &mut self,
        sql: &'static str,
        policy_digest: &str,
        event_ids: &[String],
        payloads: &[serde_json::Value],
        envelopes: &[serde_json::Value],
        custody_proofs: &[serde_json::Value],
        leaf_counts: &[i64],
        batch_checkpoint_ids: &[String],
    ) -> Result<Vec<AnchoredEventRow>, String> {
        sqlx::query_as(sql)
            .bind(policy_digest)
            .bind(event_ids)
            .bind(payloads)
            .bind(envelopes)
            .bind(custody_proofs)
            .bind(leaf_counts)
            .bind(batch_checkpoint_ids)
            .fetch_all(&mut *self.0)
            .await
            .map_err(|e| e.to_string())
    }
}

impl PgProofJournal {
    /// Insere um lote de âncoras em modo simples em uma única instrução `INSERT ... SELECT ... FROM UNNEST`.
    /// Falha de forma fechada com [`PoisonPillReason::AnchorCollision`] se o número de linhas retornadas for menor que `events.len()`.
    pub async fn insert_plain_anchors_batch_with_executor(
        executor: &mut dyn AnchorBatchSqlExecutor,
        events: &[VerifiedEvent],
        payloads: &[serde_json::Value],
    ) -> Result<Vec<EvidenceEnvelope>, ConsumeRecordError> {
        if events.is_empty() {
            return Ok(Vec::new());
        }
        if events.len() != payloads.len() {
            return Err(ConsumeRecordError::Transient(
                "mismatched plain anchor batch lengths".into(),
            ));
        }

        let mut event_ids = Vec::with_capacity(events.len());
        let mut envelopes = Vec::with_capacity(events.len());
        let mut envelope_values = Vec::with_capacity(events.len());
        for event in events {
            let envelope = event
                .envelope()
                .map_err(|e| ConsumeRecordError::Permanent {
                    reason: PoisonPillReason::InvalidEvent,
                    detail: e,
                })?;
            let env_json = serde_json::to_value(&envelope)
                .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;
            event_ids.push(event.event_id.clone());
            envelopes.push(envelope);
            envelope_values.push(env_json);
        }

        let returned = executor
            .execute_insert_plain_anchors_batch(
                INSERT_PLAIN_ANCHORS_BATCH_SQL,
                &event_ids,
                payloads,
                &envelope_values,
            )
            .await
            .map_err(ConsumeRecordError::Transient)?;

        if returned.len() < events.len() {
            return Err(ConsumeRecordError::Permanent {
                reason: PoisonPillReason::AnchorCollision,
                detail: "anchor id collision".into(),
            });
        }

        Ok(envelopes)
    }

    /// Insere um lote de âncoras com custódia em uma única instrução `INSERT ... SELECT ... FROM UNNEST`,
    /// derivando `committed_frontier` a partir do `anchored_at` da última folha do lote.
    /// Falha de forma fechada com [`PoisonPillReason::AnchorCollision`] se o número de linhas retornadas divergir de `events.len()`.
    pub async fn insert_custody_anchors_batch_with_executor(
        executor: &mut dyn AnchorBatchSqlExecutor,
        policy_hex: &str,
        events: &[VerifiedEvent],
        payloads: &[serde_json::Value],
        sealed_batch: Vec<(EvidenceEnvelope, AskAnchorCustodyProof)>,
    ) -> Result<(Vec<EvidenceEnvelope>, Option<AnchorFrontier>), ConsumeRecordError> {
        if events.is_empty() {
            return Ok((Vec::new(), None));
        }

        let batch = CustodyAnchorBatchColumns::from_sealed_batch(events, payloads, sealed_batch)
            .map_err(ConsumeRecordError::Transient)?;

        let returned = executor
            .execute_insert_custody_anchors_batch(
                INSERT_CUSTODY_ANCHORS_BATCH_SQL,
                policy_hex,
                &batch.event_ids,
                &batch.payloads,
                &batch.envelopes,
                &batch.custody_proofs,
                &batch.leaf_counts,
                &batch.batch_checkpoint_ids,
            )
            .await
            .map_err(ConsumeRecordError::Transient)?;

        if returned.len() != batch.len() {
            return Err(ConsumeRecordError::Permanent {
                reason: PoisonPillReason::AnchorCollision,
                detail: "anchor id collision".into(),
            });
        }

        let committed_frontier = if let Some(candidate) = batch.frontier_candidate {
            let anchored_at = returned
                .iter()
                .find(|(event_id, _)| event_id == &candidate.event_id)
                .map(|(_, anchored_at)| *anchored_at)
                .ok_or_else(|| ConsumeRecordError::Permanent {
                    reason: PoisonPillReason::AnchorCollision,
                    detail: "anchor id collision".into(),
                })?;
            Some(
                AnchorFrontier::from_checkpoint(
                    candidate.event_id,
                    anchored_at,
                    &candidate.checkpoint,
                )
                .map_err(ConsumeRecordError::Transient)?,
            )
        } else {
            None
        };

        Ok((batch.committed_envelopes, committed_frontier))
    }
}

/// Consulta SQL em lote para marcar recibos pendentes como selados em uma única instrução.
pub const MARK_EVENTS_SEALED_BATCH_SQL: &str = "UPDATE ask_custody_receipts AS r \
     SET status = $1, \
         batch_id = $2, \
         envelope = u.envelope, \
         leaf_index = u.leaf_index, \
         leaf_count = u.leaf_count, \
         mmr_inclusion_steps = u.mmr_inclusion_steps, \
         sealed_at = now() \
     FROM UNNEST( \
         $3::text[], \
         $4::jsonb[], \
         $5::bigint[], \
         $6::bigint[], \
         $7::jsonb[] \
     ) AS u(receipt_id, envelope, leaf_index, leaf_count, mmr_inclusion_steps) \
     WHERE r.receipt_id = u.receipt_id \
       AND r.receipt_id = ANY($3::text[]) \
       AND r.status = 'pending'";

/// Contrato de execução SQL para persistência em lote de recibos selados.
#[async_trait]
pub trait SealedBatchSqlExecutor: Send {
    async fn execute_insert_batch(
        &mut self,
        sql: &'static str,
        batch: &crate::custody::CustodyBatchRecord,
        checkpoint_json: serde_json::Value,
        rekor_json: Option<serde_json::Value>,
    ) -> Result<(), String>;

    #[allow(clippy::too_many_arguments)]
    async fn execute_mark_events_sealed_batch(
        &mut self,
        sql: &'static str,
        batch_id: &str,
        status: crate::custody::ReceiptStatus,
        receipt_ids: &[String],
        envelopes: &[serde_json::Value],
        leaf_indices: &[i64],
        leaf_counts: &[i64],
        mmr_inclusion_steps: &[serde_json::Value],
    ) -> Result<u64, String>;
}

/// Consulta SQL para inserção de registro de lote em `ask_custody_batches`.
const INSERT_CUSTODY_BATCH_SQL: &str = "INSERT INTO ask_custody_batches( \
        batch_id, status, policy_digest, leaf_count, checkpoint, \
        ots_proof_hex, ots_pending_commitment_hex, ots_calendar_url, \
        ots_bitcoin_block_height, ots_bitcoin_merkle_root_hex, rekor_witness, anchored_at \
     ) VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, \
        CASE WHEN $2 = 'anchored' THEN now() ELSE NULL END)";

struct PgTxSealedBatchExecutor<'a>(&'a mut sqlx::PgConnection);

#[async_trait]
impl SealedBatchSqlExecutor for PgTxSealedBatchExecutor<'_> {
    async fn execute_insert_batch(
        &mut self,
        sql: &'static str,
        batch: &crate::custody::CustodyBatchRecord,
        checkpoint_json: serde_json::Value,
        rekor_json: Option<serde_json::Value>,
    ) -> Result<(), String> {
        sqlx::query(sql)
            .bind(&batch.batch_id)
            .bind(batch.status.as_str())
            .bind(&batch.policy_digest_hex)
            .bind(batch.leaf_count as i64)
            .bind(checkpoint_json)
            .bind(&batch.ots_proof_hex)
            .bind(&batch.ots_pending_commitment_hex)
            .bind(&batch.ots_calendar_url)
            .bind(batch.ots_bitcoin_block_height.map(|h| h as i64))
            .bind(&batch.ots_bitcoin_merkle_root_hex)
            .bind(rekor_json)
            .execute(&mut *self.0)
            .await
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn execute_mark_events_sealed_batch(
        &mut self,
        sql: &'static str,
        batch_id: &str,
        status: crate::custody::ReceiptStatus,
        receipt_ids: &[String],
        envelopes: &[serde_json::Value],
        leaf_indices: &[i64],
        leaf_counts: &[i64],
        mmr_inclusion_steps: &[serde_json::Value],
    ) -> Result<u64, String> {
        let res = sqlx::query(sql)
            .bind(status.as_str())
            .bind(batch_id)
            .bind(receipt_ids)
            .bind(envelopes)
            .bind(leaf_indices)
            .bind(leaf_counts)
            .bind(mmr_inclusion_steps)
            .execute(&mut *self.0)
            .await
            .map_err(|e| e.to_string())?;
        Ok(res.rows_affected())
    }
}

impl PgProofJournal {
    /// Executa a atualização em conjunto dos recibos selados usando uma única instrução SQL `UPDATE ... FROM UNNEST`.
    pub async fn mark_events_sealed_batch_with_executor(
        executor: &mut dyn SealedBatchSqlExecutor,
        batch_id: &str,
        status: crate::custody::ReceiptStatus,
        updates: &[crate::custody::SealedReceiptUpdate],
    ) -> Result<u64, String> {
        if updates.is_empty() {
            return Ok(0);
        }
        let mut receipt_ids = Vec::with_capacity(updates.len());
        let mut envelopes = Vec::with_capacity(updates.len());
        let mut leaf_indices = Vec::with_capacity(updates.len());
        let mut leaf_counts = Vec::with_capacity(updates.len());
        let mut mmr_inclusion_steps = Vec::with_capacity(updates.len());

        for update in updates {
            receipt_ids.push(update.receipt_id.clone());
            envelopes.push(serde_json::to_value(&update.envelope).map_err(|e| e.to_string())?);
            leaf_indices.push(
                i64::try_from(update.leaf_index)
                    .map_err(|_| "leaf_index excede i64::MAX".to_string())?,
            );
            leaf_counts.push(
                i64::try_from(update.leaf_count)
                    .map_err(|_| "leaf_count excede i64::MAX".to_string())?,
            );
            mmr_inclusion_steps.push(
                serde_json::to_value(&update.mmr_inclusion_steps).map_err(|e| e.to_string())?,
            );
        }

        executor
            .execute_mark_events_sealed_batch(
                MARK_EVENTS_SEALED_BATCH_SQL,
                batch_id,
                status,
                &receipt_ids,
                &envelopes,
                &leaf_indices,
                &leaf_counts,
                &mmr_inclusion_steps,
            )
            .await
    }

    /// Persiste o registro do lote e atualiza todos os recibos selados em no máximo duas instruções SQL.
    pub async fn commit_sealed_batch_with_executor(
        executor: &mut dyn SealedBatchSqlExecutor,
        batch: &crate::custody::CustodyBatchRecord,
        updates: &[crate::custody::SealedReceiptUpdate],
    ) -> Result<u64, String> {
        let checkpoint_json = serde_json::to_value(&batch.checkpoint).map_err(|e| e.to_string())?;
        let rekor_json = batch
            .rekor_witness
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| e.to_string())?;
        executor
            .execute_insert_batch(INSERT_CUSTODY_BATCH_SQL, batch, checkpoint_json, rekor_json)
            .await?;
        Self::mark_events_sealed_batch_with_executor(
            executor,
            &batch.batch_id,
            batch.status,
            updates,
        )
        .await
    }
}

/// Consulta SQL em lote para garantir a existência dos cursores de partições em `ask_kafka_cursors` via `UNNEST`.
pub const ENSURE_TOPIC_CURSORS_BATCH_SQL: &str =
    "INSERT INTO ask_kafka_cursors(topic, partition, next_offset) \
     SELECT $1, p, 0 \
     FROM UNNEST($2::int4[]) AS p \
     ON CONFLICT (topic, partition) DO NOTHING";

/// Consulta SQL em lote para ler os cursores duráveis das partições solicitadas em `ask_kafka_cursors`.
pub const FETCH_TOPIC_CURSORS_BATCH_SQL: &str = "SELECT partition, next_offset \
     FROM ask_kafka_cursors \
     WHERE topic = $1 AND partition = ANY($2::int4[])";

/// Contrato de execução SQL para inicialização e leitura em lote de cursores Kafka em `ask_kafka_cursors`.
#[async_trait]
pub trait TopicCursorBatchSqlExecutor: Send {
    async fn execute_ensure_topic_cursors_batch(
        &mut self,
        sql: &'static str,
        topic: &str,
        partitions: &[i32],
    ) -> Result<(), String>;

    async fn execute_fetch_topic_cursors_batch(
        &mut self,
        sql: &'static str,
        topic: &str,
        partitions: &[i32],
    ) -> Result<Vec<(i32, i64)>, String>;
}

struct PgTxTopicCursorBatchExecutor<'a>(&'a mut sqlx::PgConnection);

#[async_trait]
impl TopicCursorBatchSqlExecutor for PgTxTopicCursorBatchExecutor<'_> {
    async fn execute_ensure_topic_cursors_batch(
        &mut self,
        sql: &'static str,
        topic: &str,
        partitions: &[i32],
    ) -> Result<(), String> {
        sqlx::query(sql)
            .bind(topic)
            .bind(partitions)
            .execute(&mut *self.0)
            .await
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn execute_fetch_topic_cursors_batch(
        &mut self,
        sql: &'static str,
        topic: &str,
        partitions: &[i32],
    ) -> Result<Vec<(i32, i64)>, String> {
        sqlx::query_as(sql)
            .bind(topic)
            .bind(partitions)
            .fetch_all(&mut *self.0)
            .await
            .map_err(|e| e.to_string())
    }
}

impl PgProofJournal {
    /// Inicializa (se ausentes) e lê em lote os cursores de `partitions` para `topic`
    /// usando um executor SQL injetável, falhando fechado se alguma partição solicitada
    /// estiver ausente ou possuir offset negativo.
    pub async fn ensure_and_fetch_topic_cursors_with_executor(
        executor: &mut dyn TopicCursorBatchSqlExecutor,
        topic: &str,
        partitions: &[i32],
    ) -> Result<HashMap<i32, i64>, String> {
        if partitions.is_empty() {
            return Ok(HashMap::new());
        }
        if let Some(&invalid_partition) = partitions.iter().find(|&&p| p < 0) {
            return Err(format!(
                "partição Kafka inválida (negativa) em ask_kafka_cursors para tópico '{topic}': {invalid_partition}"
            ));
        }

        executor
            .execute_ensure_topic_cursors_batch(ENSURE_TOPIC_CURSORS_BATCH_SQL, topic, partitions)
            .await?;
        let rows = executor
            .execute_fetch_topic_cursors_batch(FETCH_TOPIC_CURSORS_BATCH_SQL, topic, partitions)
            .await?;

        let mut cursors = HashMap::with_capacity(rows.len());
        for (partition_id, next_offset) in rows {
            if next_offset < 0 {
                return Err(format!(
                    "offset negativo ({next_offset}) em ask_kafka_cursors para tópico '{topic}' partição {partition_id}"
                ));
            }
            cursors.insert(partition_id, next_offset);
        }

        for &partition_id in partitions {
            if !cursors.contains_key(&partition_id) {
                return Err(format!(
                    "cursor ausente em ask_kafka_cursors para tópico '{topic}' partição {partition_id}"
                ));
            }
        }

        Ok(cursors)
    }

    /// Garante a existência e lê os cursores duráveis de todas as `partitions` de `topic`
    /// em uma única transação `ask_kafka_cursors` baseada em `UNNEST`.
    pub async fn ensure_and_fetch_topic_cursors(
        &self,
        topic: &str,
        partitions: &[i32],
    ) -> Result<HashMap<i32, i64>, String> {
        if partitions.is_empty() {
            return Ok(HashMap::new());
        }
        let mut tx = self.pool.begin_system().await?;
        let mut executor = PgTxTopicCursorBatchExecutor(tx.conn());
        let cursors =
            Self::ensure_and_fetch_topic_cursors_with_executor(&mut executor, topic, partitions)
                .await?;
        tx.commit().await?;
        Ok(cursors)
    }
}

#[async_trait]
impl crate::custody::CustodyReceiptStore for PgProofJournal {
    async fn get_receipt(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<crate::custody::CustodyReceiptResponse>, String> {
        type Row = (
            String,
            String,
            String,
            String,
            serde_json::Value,
            Option<String>,
            Option<i64>,
            Option<i64>,
            Option<serde_json::Value>,
            Option<String>,
            Option<serde_json::Value>,
            Option<String>,
            Option<i64>,
            Option<String>,
            Option<serde_json::Value>,
        );
        let mut tx = self.pool.begin_tenant(tenant_id).await?;
        let row: Option<Row> = sqlx::query_as(
            "SELECT r.receipt_id, r.tenant_id, r.status, r.record_digest_hex, r.envelope, \
                    r.batch_id, r.leaf_index, r.leaf_count, r.mmr_inclusion_steps, \
                    b.policy_digest, b.checkpoint, b.ots_proof_hex, \
                    b.ots_bitcoin_block_height, b.ots_bitcoin_merkle_root_hex, b.rekor_witness \
             FROM ask_custody_receipts r \
             LEFT JOIN ask_custody_batches b ON b.batch_id = r.batch_id \
             WHERE r.tenant_id = $1 AND r.receipt_id = $2",
        )
        .bind(tenant_id)
        .bind(receipt_id)
        .fetch_optional(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await?;

        let Some((
            receipt_id,
            tenant_id,
            status_str,
            record_digest_hex,
            envelope_val,
            batch_id,
            leaf_index,
            leaf_count,
            steps_val,
            policy_digest,
            checkpoint_val,
            ots_proof_hex,
            ots_bitcoin_block_height,
            ots_bitcoin_merkle_root_hex,
            rekor_witness_val,
        )) = row
        else {
            return Ok(None);
        };

        let status = crate::custody::ReceiptStatus::parse(&status_str)?;
        let record_digest = Digest32(parse_hex32("record_digest_hex", &record_digest_hex)?);
        let envelope: EvidenceEnvelope =
            serde_json::from_value(envelope_val).map_err(|e| e.to_string())?;

        let bundle = match (
            batch_id,
            leaf_index,
            leaf_count,
            steps_val,
            policy_digest,
            checkpoint_val,
        ) {
            (
                Some(batch_id),
                Some(leaf_index),
                Some(leaf_count),
                Some(steps_val),
                Some(policy_digest_hex),
                Some(checkpoint_val),
            ) => {
                let mmr_inclusion_steps: arkhe_wormgraph::akg_mmr::InclusionProof =
                    serde_json::from_value(steps_val).map_err(|e| e.to_string())?;
                let checkpoint: SignedCheckpoint =
                    serde_json::from_value(checkpoint_val).map_err(|e| e.to_string())?;
                let rekor_witness: Option<arkhe_chain::RekorInclusionWitness> = rekor_witness_val
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|e| e.to_string())?;
                Some(crate::custody::CustodyBundle {
                    batch_id,
                    policy_digest_hex,
                    leaf_index: usize::try_from(leaf_index)
                        .map_err(|_| "negative leaf_index in custody receipt".to_string())?,
                    leaf_count: usize::try_from(leaf_count)
                        .map_err(|_| "negative leaf_count in custody receipt".to_string())?,
                    mmr_inclusion_steps,
                    checkpoint,
                    ots_proof_hex,
                    ots_bitcoin_block_height: ots_bitcoin_block_height
                        .map(|h| u64::try_from(h).map_err(|_| "negative bitcoin block height"))
                        .transpose()?,
                    ots_bitcoin_merkle_root_hex,
                    rekor_witness,
                })
            }
            _ => None,
        };

        Ok(Some(crate::custody::CustodyReceiptResponse {
            receipt_id,
            tenant_id,
            status,
            record_digest,
            envelope,
            bundle,
        }))
    }

    async fn list_pending_receipts(
        &self,
        limit: usize,
    ) -> Result<Vec<crate::custody::PendingCustodyReceipt>, String> {
        let mut tx = self.pool.begin_custody_worker().await?;
        let rows: Vec<(String, String, serde_json::Value)> = sqlx::query_as(
            "SELECT receipt_id, tenant_id, payload \
             FROM ask_custody_receipts \
             WHERE status = 'pending' \
             ORDER BY created_at ASC, receipt_id ASC \
             LIMIT $1",
        )
        .bind(limit as i64)
        .fetch_all(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await?;

        let mut out = Vec::with_capacity(rows.len());
        for (receipt_id, tenant_id, payload) in rows {
            let event: VerifiedEvent =
                serde_json::from_value(payload).map_err(|e| e.to_string())?;
            out.push(crate::custody::PendingCustodyReceipt {
                receipt_id,
                tenant_id,
                event,
            });
        }
        Ok(out)
    }

    async fn commit_sealed_batch(
        &self,
        batch: &crate::custody::CustodyBatchRecord,
        updates: &[crate::custody::SealedReceiptUpdate],
    ) -> Result<(), String> {
        let mut tx = self.pool.begin_custody_worker().await?;
        let mut executor = PgTxSealedBatchExecutor(tx.conn());
        Self::commit_sealed_batch_with_executor(&mut executor, batch, updates).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn mark_events_sealed_batch(
        &self,
        batch_id: &str,
        status: crate::custody::ReceiptStatus,
        updates: &[crate::custody::SealedReceiptUpdate],
    ) -> Result<u64, String> {
        if updates.is_empty() {
            return Ok(0);
        }
        let mut tx = self.pool.begin_custody_worker().await?;
        let mut executor = PgTxSealedBatchExecutor(tx.conn());
        let updated =
            Self::mark_events_sealed_batch_with_executor(&mut executor, batch_id, status, updates)
                .await?;
        tx.commit().await?;
        Ok(updated)
    }

    async fn list_pending_ots_batches(
        &self,
        limit: usize,
    ) -> Result<Vec<crate::custody::PendingOtsBatch>, String> {
        let mut tx = self.pool.begin_custody_worker().await?;
        let rows: Vec<(String, serde_json::Value, String, String, String)> = sqlx::query_as(
            "SELECT batch_id, checkpoint, ots_proof_hex, ots_pending_commitment_hex, ots_calendar_url \
             FROM ask_custody_batches \
             WHERE status = 'sealed' \
               AND ots_proof_hex IS NOT NULL \
               AND ots_pending_commitment_hex IS NOT NULL \
               AND ots_calendar_url IS NOT NULL \
             ORDER BY created_at ASC \
             LIMIT $1",
        )
        .bind(limit as i64)
        .fetch_all(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await?;

        let mut out = Vec::with_capacity(rows.len());
        for (
            batch_id,
            checkpoint_val,
            ots_proof_hex,
            ots_pending_commitment_hex,
            ots_calendar_url,
        ) in rows
        {
            let checkpoint: SignedCheckpoint =
                serde_json::from_value(checkpoint_val).map_err(|e| e.to_string())?;
            out.push(crate::custody::PendingOtsBatch {
                batch_id,
                checkpoint_imprint: checkpoint.timestamp_imprint(),
                ots_proof_hex,
                ots_pending_commitment_hex,
                ots_calendar_url,
            });
        }
        Ok(out)
    }

    async fn mark_batch_anchored(
        &self,
        batch_id: &str,
        ots_proof_hex: &str,
        block_height: u64,
        merkle_root_hex: &str,
    ) -> Result<(), String> {
        let mut tx = self.pool.begin_custody_worker().await?;
        sqlx::query(
            "UPDATE ask_custody_batches \
             SET status = 'anchored', \
                 ots_proof_hex = $2, \
                 ots_pending_commitment_hex = NULL, \
                 ots_bitcoin_block_height = $3, \
                 ots_bitcoin_merkle_root_hex = $4, \
                 anchored_at = now() \
             WHERE batch_id = $1",
        )
        .bind(batch_id)
        .bind(ots_proof_hex)
        .bind(block_height as i64)
        .bind(merkle_root_hex)
        .execute(tx.conn())
        .await
        .map_err(|e| e.to_string())?;

        sqlx::query("UPDATE ask_custody_receipts SET status = 'anchored' WHERE batch_id = $1")
            .bind(batch_id)
            .execute(tx.conn())
            .await
            .map_err(|e| e.to_string())?;

        tx.commit().await?;
        Ok(())
    }
}
