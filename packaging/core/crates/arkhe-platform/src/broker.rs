//! Durable event broker, entitlement cache, and bounded-spill meter publisher
//! decoupling `/v1/verify` hot-path verification from PostgreSQL billing writes
//! and Stripe API latency.
//!
//! Canonical topics:
//! - [`BILLING_METER_EVENTS_TOPIC`] (`billing.meter.events`): durable usage events
//!   emitted by `arkhe-provenance-mcp` and consumed by `arkhe-billing-api` under a
//!   durable consumer group with explicit acknowledgements.
//! - [`BILLING_ENTITLEMENT_UPDATES_TOPIC`] (`billing.entitlement.updates`): tenant
//!   subscription status changes broadcast by `arkhe-billing-api` after Stripe
//!   webhooks and consumed by every `arkhe-provenance-mcp` pod to update its
//!   in-process [`EntitlementCache`].

use crate::billing::{is_entitled_status, LedgerMeterEvent, TenantBillingAccount};
use async_nats::jetstream;
use async_nats::jetstream::consumer::pull::Config as PullConsumerConfig;
use async_nats::jetstream::consumer::{AckPolicy, DeliverPolicy};
use async_nats::jetstream::stream::{Config as StreamConfig, RetentionPolicy, StorageType};
use chrono::{DateTime, Utc};
use futures_util::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::broadcast;

pub const BILLING_METER_EVENTS_TOPIC: &str = "billing.meter.events";
pub const BILLING_ENTITLEMENT_UPDATES_TOPIC: &str = "billing.entitlement.updates";

pub const METER_EVENT_SCHEMA: &str = "arkhe-billing-meter-event/v1";
pub const ENTITLEMENT_UPDATE_SCHEMA: &str = "arkhe-billing-entitlement-update/v1";

pub const METER_STREAM_NAME: &str = "ARKHE_BILLING_METER";
pub const ENTITLEMENT_STREAM_NAME: &str = "ARKHE_BILLING_ENTITLEMENTS";
pub const DEFAULT_METER_CONSUMER_GROUP: &str = "arkhe-billing-meter-consumer";

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type BoxStream<T> = Pin<Box<dyn Stream<Item = T> + Send>>;

/// Durable verification usage event published to `billing.meter.events`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeterUsageEvent {
    pub schema: String,
    pub tenant_id: String,
    pub seat: String,
    pub idempotency_key: String,
    pub receipt_id: String,
    pub overall: String,
    pub units: u64,
    pub recorded_at: DateTime<Utc>,
}

impl MeterUsageEvent {
    pub fn new_now(
        tenant_id: String,
        seat: String,
        idempotency_key: String,
        receipt_id: String,
        overall: String,
    ) -> Self {
        Self {
            schema: METER_EVENT_SCHEMA.to_string(),
            tenant_id,
            seat,
            idempotency_key,
            receipt_id,
            overall,
            units: 1,
            recorded_at: Utc::now(),
        }
    }

    /// Deterministic deduplication key (`{tenant_id}:{idempotency_key}`) used for
    /// JetStream `Nats-Msg-Id` and Stripe Meter Event identifiers.
    pub fn dedup_id(&self) -> String {
        format!("{}:{}", self.tenant_id, self.idempotency_key)
    }

    /// Convert into a [`LedgerMeterEvent`] for PostgreSQL / Stripe billing persistence.
    pub fn to_ledger_meter_event(&self) -> LedgerMeterEvent {
        LedgerMeterEvent {
            tenant_id: self.tenant_id.clone(),
            seat: self.seat.clone(),
            idempotency_key: self.idempotency_key.clone(),
            receipt_id: self.receipt_id.clone(),
            overall: self.overall.clone(),
            units: self.units,
            recorded_at: self.recorded_at,
            stripe_usage_record_id: None,
        }
    }
}

/// Tenant subscription entitlement broadcast published to `billing.entitlement.updates`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EntitlementUpdateEvent {
    pub schema: String,
    pub event_id: String,
    pub tenant_id: String,
    pub plan_tier: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stripe_customer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stripe_subscription_id: Option<String>,
    pub updated_at: DateTime<Utc>,
}

impl EntitlementUpdateEvent {
    pub fn from_account(event_id: impl Into<String>, account: &TenantBillingAccount) -> Self {
        Self {
            schema: ENTITLEMENT_UPDATE_SCHEMA.to_string(),
            event_id: event_id.into(),
            tenant_id: account.tenant_id.clone(),
            plan_tier: account.plan_tier.clone(),
            status: account.status.clone(),
            stripe_customer_id: Some(account.stripe_customer_id.clone()),
            stripe_subscription_id: account.stripe_subscription_id.clone(),
            updated_at: account.updated_at,
        }
    }

    pub fn to_entitlement(&self) -> TenantEntitlement {
        TenantEntitlement {
            tenant_id: self.tenant_id.clone(),
            plan_tier: self.plan_tier.clone(),
            status: self.status.clone(),
            updated_at: self.updated_at,
        }
    }
}

/// Locally cached entitlement snapshot for a single tenant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TenantEntitlement {
    pub tenant_id: String,
    pub plan_tier: String,
    pub status: String,
    pub updated_at: DateTime<Utc>,
}

impl TenantEntitlement {
    pub fn is_entitled(&self) -> bool {
        is_entitled_status(&self.status)
    }

    pub fn from_account(account: &TenantBillingAccount) -> Self {
        Self {
            tenant_id: account.tenant_id.clone(),
            plan_tier: account.plan_tier.clone(),
            status: account.status.clone(),
            updated_at: account.updated_at,
        }
    }
}

/// Decision returned by [`EntitlementCache::check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntitlementDecision {
    Allowed { plan_tier: String, status: String },
    Denied { status: String },
    Unknown,
}

/// Lock-free-read in-process tenant entitlement snapshot cache hydrated on startup
/// and updated asynchronously from `billing.entitlement.updates` and periodic
/// PostgreSQL reconciliation.
#[derive(Debug, Default)]
pub struct EntitlementCache {
    entries: RwLock<HashMap<String, TenantEntitlement>>,
}

impl EntitlementCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Hydrate or reconcile multiple tenant entitlement snapshots.
    /// Applies monotonic `updated_at` ordering so older snapshots do not overwrite newer events.
    pub fn hydrate(&self, items: impl IntoIterator<Item = TenantEntitlement>) {
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        for item in items {
            let replace = guard
                .get(&item.tenant_id)
                .is_none_or(|existing| item.updated_at >= existing.updated_at);
            if replace {
                guard.insert(item.tenant_id.clone(), item);
            }
        }
    }

    /// Apply a single [`EntitlementUpdateEvent`] monotonically by `updated_at`.
    /// Returns `true` if the cache entry was inserted or updated.
    pub fn apply_update(&self, event: &EntitlementUpdateEvent) -> bool {
        let item = event.to_entitlement();
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        let replace = guard
            .get(&item.tenant_id)
            .is_none_or(|existing| item.updated_at >= existing.updated_at);
        if replace {
            guard.insert(item.tenant_id.clone(), item);
            true
        } else {
            false
        }
    }

    /// Directly upsert a tenant entitlement snapshot (used in startup hydration and tests).
    pub fn upsert(&self, item: TenantEntitlement) {
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(item.tenant_id.clone(), item);
    }

    /// Check entitlement for `tenant_id` without touching PostgreSQL or Stripe.
    pub fn check(&self, tenant_id: &str) -> EntitlementDecision {
        let guard = self.entries.read().unwrap_or_else(|e| e.into_inner());
        match guard.get(tenant_id) {
            None => EntitlementDecision::Unknown,
            Some(ent) if ent.is_entitled() => EntitlementDecision::Allowed {
                plan_tier: ent.plan_tier.clone(),
                status: ent.status.clone(),
            },
            Some(ent) => EntitlementDecision::Denied {
                status: ent.status.clone(),
            },
        }
    }

    pub fn get(&self, tenant_id: &str) -> Option<TenantEntitlement> {
        let guard = self.entries.read().unwrap_or_else(|e| e.into_inner());
        guard.get(tenant_id).cloned()
    }

    pub fn list_tenant_ids(&self) -> Vec<String> {
        let guard = self.entries.read().unwrap_or_else(|e| e.into_inner());
        guard.keys().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.entries.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Errors produced by [`BillingEventBroker`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerError {
    Unavailable(String),
    Serialization(String),
    Protocol(String),
}

impl std::fmt::Display for BrokerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(msg) => write!(f, "event broker unavailable: {msg}"),
            Self::Serialization(msg) => write!(f, "event broker serialization error: {msg}"),
            Self::Protocol(msg) => write!(f, "event broker protocol error: {msg}"),
        }
    }
}

impl std::error::Error for BrokerError {}

/// Explicit acknowledgement handle for a consumed broker message.
pub trait AckHandle: Send + Sync {
    fn ack(&self) -> BoxFuture<'_, Result<(), BrokerError>>;
    fn nack(&self) -> BoxFuture<'_, Result<(), BrokerError>>;
}

/// Consumed message envelope pairing a decoded payload with explicit ack/nack controls.
pub struct BrokerMessage<T> {
    pub payload: T,
    ack_handle: Box<dyn AckHandle>,
}

impl<T> BrokerMessage<T> {
    pub fn new(payload: T, ack_handle: Box<dyn AckHandle>) -> Self {
        Self {
            payload,
            ack_handle,
        }
    }

    pub async fn ack(self) -> Result<(), BrokerError> {
        self.ack_handle.ack().await
    }

    pub async fn nack(self) -> Result<(), BrokerError> {
        self.ack_handle.nack().await
    }
}

/// Durable event broker trait abstracting NATS JetStream and in-memory test brokers.
pub trait BillingEventBroker: Send + Sync {
    fn publish_meter_event<'a>(
        &'a self,
        event: &'a MeterUsageEvent,
    ) -> BoxFuture<'a, Result<(), BrokerError>>;

    fn publish_entitlement_update<'a>(
        &'a self,
        event: &'a EntitlementUpdateEvent,
    ) -> BoxFuture<'a, Result<(), BrokerError>>;

    fn subscribe_meter_events<'a>(
        &'a self,
        consumer_group: &'a str,
    ) -> BoxFuture<'a, Result<BoxStream<BrokerMessage<MeterUsageEvent>>, BrokerError>>;

    fn subscribe_entitlement_updates<'a>(
        &'a self,
        consumer_name: &'a str,
    ) -> BoxFuture<'a, Result<BoxStream<BrokerMessage<EntitlementUpdateEvent>>, BrokerError>>;

    fn health_check(&self) -> BoxFuture<'_, Result<(), BrokerError>>;
}

/// Policy enforced on `/v1/verify` when the event broker is unreachable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerOutagePolicy {
    /// Reject `/v1/verify` with `503 Service Unavailable` to prevent silent revenue loss.
    FailClosed,
    /// Append up to `max_events` meter events to a local durable JSONL spill file;
    /// once the spill buffer reaches `max_events`, fail closed with `503 Service Unavailable`.
    BoundedSpill { path: PathBuf, max_events: usize },
}

/// Result of publishing a meter usage event through [`MeterPublisher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishOutcome {
    Published,
    Spilled { pending_count: usize },
}

/// High-level publisher used by `arkhe-provenance-mcp` that enforces
/// [`BrokerOutagePolicy`] when the broker is unreachable and supports draining
/// spilled events back to the broker upon recovery.
pub struct MeterPublisher {
    broker: Arc<dyn BillingEventBroker>,
    policy: BrokerOutagePolicy,
    spill_lock: Mutex<()>,
}

impl MeterPublisher {
    pub fn new(broker: Arc<dyn BillingEventBroker>, policy: BrokerOutagePolicy) -> Self {
        Self {
            broker,
            policy,
            spill_lock: Mutex::new(()),
        }
    }

    pub fn policy(&self) -> &BrokerOutagePolicy {
        &self.policy
    }

    pub fn broker(&self) -> &Arc<dyn BillingEventBroker> {
        &self.broker
    }

    /// Publish `event` to `billing.meter.events`, falling back to bounded local spill
    /// or failing closed according to [`BrokerOutagePolicy`].
    pub async fn publish(&self, event: &MeterUsageEvent) -> Result<PublishOutcome, BrokerError> {
        match self.broker.publish_meter_event(event).await {
            Ok(()) => Ok(PublishOutcome::Published),
            Err(err) => match &self.policy {
                BrokerOutagePolicy::FailClosed => Err(err),
                BrokerOutagePolicy::BoundedSpill { path, max_events } => {
                    let pending = self.append_spill(path, *max_events, event)?;
                    Ok(PublishOutcome::Spilled {
                        pending_count: pending,
                    })
                }
            },
        }
    }

    fn append_spill(
        &self,
        path: &Path,
        max_events: usize,
        event: &MeterUsageEvent,
    ) -> Result<usize, BrokerError> {
        let _guard = self.spill_lock.lock().unwrap_or_else(|e| e.into_inner());
        let existing_count = if path.exists() {
            let file = fs::File::open(path)
                .map_err(|e| BrokerError::Unavailable(format!("spill open failed: {e}")))?;
            BufReader::new(file)
                .lines()
                .filter(|l| l.as_ref().is_ok_and(|s| !s.trim().is_empty()))
                .count()
        } else {
            0
        };
        if existing_count >= max_events {
            return Err(BrokerError::Unavailable(format!(
                "local meter spill buffer full ({existing_count}/{max_events}); failing closed"
            )));
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| BrokerError::Unavailable(format!("spill dir failed: {e}")))?;
            }
        }
        let line = serde_json::to_string(event)
            .map_err(|e| BrokerError::Serialization(e.to_string()))?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| BrokerError::Unavailable(format!("spill write open failed: {e}")))?;
        writeln!(file, "{line}")
            .map_err(|e| BrokerError::Unavailable(format!("spill write failed: {e}")))?;
        file.sync_data()
            .map_err(|e| BrokerError::Unavailable(format!("spill sync failed: {e}")))?;
        Ok(existing_count + 1)
    }

    /// Replay spilled events from disk back to the broker once it becomes reachable.
    /// Returns the number of events successfully drained.
    pub async fn drain_spill(&self) -> Result<usize, BrokerError> {
        let BrokerOutagePolicy::BoundedSpill { path, .. } = &self.policy else {
            return Ok(0);
        };
        let events: Vec<MeterUsageEvent> = {
            let _guard = self.spill_lock.lock().unwrap_or_else(|e| e.into_inner());
            if !path.exists() {
                return Ok(0);
            }
            let file = fs::File::open(path)
                .map_err(|e| BrokerError::Unavailable(format!("spill read failed: {e}")))?;
            let mut parsed = Vec::new();
            for line in BufReader::new(file).lines() {
                let line = line
                    .map_err(|e| BrokerError::Unavailable(format!("spill line read failed: {e}")))?;
                if line.trim().is_empty() {
                    continue;
                }
                let ev: MeterUsageEvent = serde_json::from_str(&line)
                    .map_err(|e| BrokerError::Serialization(e.to_string()))?;
                parsed.push(ev);
            }
            parsed
        };

        if events.is_empty() {
            return Ok(0);
        }

        let mut drained = 0usize;
        for ev in &events {
            if self.broker.publish_meter_event(ev).await.is_ok() {
                drained += 1;
            } else {
                break;
            }
        }

        if drained > 0 {
            let _guard = self.spill_lock.lock().unwrap_or_else(|e| e.into_inner());
            let remaining = &events[drained..];
            if remaining.is_empty() {
                let _ = fs::remove_file(path);
            } else {
                let tmp = path.with_extension("jsonl.tmp");
                let mut f = fs::File::create(&tmp)
                    .map_err(|e| BrokerError::Unavailable(format!("spill rewrite failed: {e}")))?;
                for ev in remaining {
                    let line = serde_json::to_string(ev)
                        .map_err(|e| BrokerError::Serialization(e.to_string()))?;
                    writeln!(f, "{line}").map_err(|e| {
                        BrokerError::Unavailable(format!("spill rewrite failed: {e}"))
                    })?;
                }
                f.sync_data()
                    .map_err(|e| BrokerError::Unavailable(format!("spill sync failed: {e}")))?;
                fs::rename(&tmp, path)
                    .map_err(|e| BrokerError::Unavailable(format!("spill rename failed: {e}")))?;
            }
        }

        Ok(drained)
    }
}

// ---------------------------------------------------------------------------
// In-Memory Durable Broker (for deterministic unit/integration tests)
// ---------------------------------------------------------------------------

struct InMemoryMeterState {
    next_seq: u64,
    /// All persisted meter messages `(seq, event)` retained until acked by a consumer group.
    log: VecDeque<(u64, MeterUsageEvent)>,
    /// Deduplication set matching JetStream `Nats-Msg-Id`.
    dedup_ids: HashSet<String>,
    /// Per consumer-group set of acknowledged sequence numbers.
    acked_by_group: HashMap<String, HashSet<u64>>,
    /// Per consumer-group set of currently in-flight sequence numbers.
    in_flight_by_group: HashMap<String, HashSet<u64>>,
}

impl Default for InMemoryMeterState {
    fn default() -> Self {
        Self {
            next_seq: 1,
            log: VecDeque::new(),
            dedup_ids: HashSet::new(),
            acked_by_group: HashMap::new(),
            in_flight_by_group: HashMap::new(),
        }
    }
}

struct InMemoryAckHandle {
    state: Arc<Mutex<InMemoryMeterState>>,
    group: String,
    seq: u64,
    settled: AtomicBool,
}

impl AckHandle for InMemoryAckHandle {
    fn ack(&self) -> BoxFuture<'_, Result<(), BrokerError>> {
        Box::pin(async move {
            if !self.settled.swap(true, Ordering::SeqCst) {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .in_flight_by_group
                    .entry(self.group.clone())
                    .or_default()
                    .remove(&self.seq);
                guard
                    .acked_by_group
                    .entry(self.group.clone())
                    .or_default()
                    .insert(self.seq);
            }
            Ok(())
        })
    }

    fn nack(&self) -> BoxFuture<'_, Result<(), BrokerError>> {
        Box::pin(async move {
            if !self.settled.swap(true, Ordering::SeqCst) {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .in_flight_by_group
                    .entry(self.group.clone())
                    .or_default()
                    .remove(&self.seq);
            }
            Ok(())
        })
    }
}

impl Drop for InMemoryAckHandle {
    fn drop(&mut self) {
        // If a consumer crashes/drops without calling ack(), release in-flight so
        // the next consumer in the group redelivers the message!
        if !self.settled.load(Ordering::SeqCst) {
            if let Ok(mut guard) = self.state.lock() {
                if let Some(in_flight) = guard.in_flight_by_group.get_mut(&self.group) {
                    in_flight.remove(&self.seq);
                }
            }
        }
    }
}

struct NoopAckHandle;
impl AckHandle for NoopAckHandle {
    fn ack(&self) -> BoxFuture<'_, Result<(), BrokerError>> {
        Box::pin(async { Ok(()) })
    }
    fn nack(&self) -> BoxFuture<'_, Result<(), BrokerError>> {
        Box::pin(async { Ok(()) })
    }
}

/// Deterministic in-memory durable event broker with consumer-group explicit ack /
/// crash-redelivery semantics, `Nats-Msg-Id` deduplication, entitlement fan-out,
/// and toggleable reachability for testing outage policies.
pub struct InMemoryBroker {
    reachable: AtomicBool,
    meter_state: Arc<Mutex<InMemoryMeterState>>,
    meter_notify: Arc<tokio::sync::Notify>,
    entitlement_history: Arc<Mutex<Vec<EntitlementUpdateEvent>>>,
    entitlement_tx: broadcast::Sender<EntitlementUpdateEvent>,
    published_meter_count: AtomicU64,
    published_entitlement_count: AtomicU64,
}

impl Default for InMemoryBroker {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryBroker {
    pub fn new() -> Self {
        let (entitlement_tx, _) = broadcast::channel(1024);
        Self {
            reachable: AtomicBool::new(true),
            meter_state: Arc::new(Mutex::new(InMemoryMeterState::default())),
            meter_notify: Arc::new(tokio::sync::Notify::new()),
            entitlement_history: Arc::new(Mutex::new(Vec::new())),
            entitlement_tx,
            published_meter_count: AtomicU64::new(0),
            published_entitlement_count: AtomicU64::new(0),
        }
    }

    /// Simulate broker network partition or outage.
    pub fn set_reachable(&self, reachable: bool) {
        self.reachable.store(reachable, Ordering::SeqCst);
        if reachable {
            self.meter_notify.notify_waiters();
        }
    }

    pub fn is_reachable(&self) -> bool {
        self.reachable.load(Ordering::SeqCst)
    }

    pub fn published_meter_count(&self) -> u64 {
        self.published_meter_count.load(Ordering::Relaxed)
    }

    /// Snapshot of all meter events currently persisted in the in-memory stream.
    pub fn published_meter_events(&self) -> Vec<MeterUsageEvent> {
        let guard = self.meter_state.lock().unwrap_or_else(|e| e.into_inner());
        guard.log.iter().map(|(_, ev)| ev.clone()).collect()
    }

    pub fn published_entitlement_count(&self) -> u64 {
        self.published_entitlement_count.load(Ordering::Relaxed)
    }

    /// Return the number of unacknowledged meter messages for `consumer_group`.
    pub fn unacked_meter_count(&self, consumer_group: &str) -> usize {
        let guard = self.meter_state.lock().unwrap_or_else(|e| e.into_inner());
        let acked = guard.acked_by_group.get(consumer_group);
        guard
            .log
            .iter()
            .filter(|(seq, _)| !acked.is_some_and(|set| set.contains(seq)))
            .count()
    }

    fn ensure_reachable(&self) -> Result<(), BrokerError> {
        if self.reachable.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(BrokerError::Unavailable(
                "in-memory broker marked unreachable".to_string(),
            ))
        }
    }
}

impl BillingEventBroker for InMemoryBroker {
    fn publish_meter_event<'a>(
        &'a self,
        event: &'a MeterUsageEvent,
    ) -> BoxFuture<'a, Result<(), BrokerError>> {
        Box::pin(async move {
            self.ensure_reachable()?;
            let dedup = event.dedup_id();
            {
                let mut guard = self.meter_state.lock().unwrap_or_else(|e| e.into_inner());
                if guard.dedup_ids.insert(dedup) {
                    let seq = guard.next_seq;
                    guard.next_seq += 1;
                    guard.log.push_back((seq, event.clone()));
                    self.published_meter_count.fetch_add(1, Ordering::Relaxed);
                }
            }
            self.meter_notify.notify_waiters();
            Ok(())
        })
    }

    fn publish_entitlement_update<'a>(
        &'a self,
        event: &'a EntitlementUpdateEvent,
    ) -> BoxFuture<'a, Result<(), BrokerError>> {
        Box::pin(async move {
            self.ensure_reachable()?;
            {
                let mut history = self
                    .entitlement_history
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                history.push(event.clone());
            }
            self.published_entitlement_count
                .fetch_add(1, Ordering::Relaxed);
            let _ = self.entitlement_tx.send(event.clone());
            Ok(())
        })
    }

    fn subscribe_meter_events<'a>(
        &'a self,
        consumer_group: &'a str,
    ) -> BoxFuture<'a, Result<BoxStream<BrokerMessage<MeterUsageEvent>>, BrokerError>> {
        let group = consumer_group.to_string();
        Box::pin(async move {
            self.ensure_reachable()?;
            let state = Arc::clone(&self.meter_state);
            let notify = Arc::clone(&self.meter_notify);
            let (tx, rx) = tokio::sync::mpsc::channel(256);
            tokio::spawn(async move {
                loop {
                    let next_item = {
                        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                        let acked = guard.acked_by_group.get(&group).cloned().unwrap_or_default();
                        let in_flight = guard
                            .in_flight_by_group
                            .get(&group)
                            .cloned()
                            .unwrap_or_default();
                        let found = guard
                            .log
                            .iter()
                            .find(|(seq, _)| !acked.contains(seq) && !in_flight.contains(seq))
                            .cloned();
                        if let Some((seq, _)) = &found {
                            guard
                                .in_flight_by_group
                                .entry(group.clone())
                                .or_default()
                                .insert(*seq);
                        }
                        found
                    };

                    if let Some((seq, ev)) = next_item {
                        let handle = Box::new(InMemoryAckHandle {
                            state: Arc::clone(&state),
                            group: group.clone(),
                            seq,
                            settled: AtomicBool::new(false),
                        });
                        if tx.send(BrokerMessage::new(ev, handle)).await.is_err() {
                            break;
                        }
                    } else if tx.is_closed() {
                        break;
                    } else {
                        tokio::select! {
                            _ = notify.notified() => {}
                            _ = tokio::time::sleep(Duration::from_millis(25)) => {}
                            _ = tx.closed() => break,
                        }
                    }
                }
            });
            let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                rx.recv().await.map(|item| (item, rx))
            });
            Ok(Box::pin(stream) as BoxStream<BrokerMessage<MeterUsageEvent>>)
        })
    }

    fn subscribe_entitlement_updates<'a>(
        &'a self,
        _consumer_name: &'a str,
    ) -> BoxFuture<'a, Result<BoxStream<BrokerMessage<EntitlementUpdateEvent>>, BrokerError>> {
        Box::pin(async move {
            self.ensure_reachable()?;
            let mut rx = self.entitlement_tx.subscribe();
            let snapshot = self
                .entitlement_history
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let (tx, out_rx) = tokio::sync::mpsc::channel(256);
            tokio::spawn(async move {
                for ev in snapshot {
                    if tx
                        .send(BrokerMessage::new(ev, Box::new(NoopAckHandle)))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                loop {
                    match rx.recv().await {
                        Ok(ev) => {
                            if tx
                                .send(BrokerMessage::new(ev, Box::new(NoopAckHandle)))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
            let stream = futures_util::stream::unfold(out_rx, |mut rx| async move {
                rx.recv().await.map(|item| (item, rx))
            });
            Ok(Box::pin(stream) as BoxStream<BrokerMessage<EntitlementUpdateEvent>>)
        })
    }

    fn health_check(&self) -> BoxFuture<'_, Result<(), BrokerError>> {
        Box::pin(async move { self.ensure_reachable() })
    }
}

// ---------------------------------------------------------------------------
// NATS JetStream Durable Broker
// ---------------------------------------------------------------------------

struct NatsAckHandle {
    msg: Mutex<Option<jetstream::Message>>,
}

impl AckHandle for NatsAckHandle {
    fn ack(&self) -> BoxFuture<'_, Result<(), BrokerError>> {
        Box::pin(async move {
            let msg = self.msg.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(m) = msg {
                m.ack()
                    .await
                    .map_err(|e| BrokerError::Protocol(format!("nats ack failed: {e}")))?;
            }
            Ok(())
        })
    }

    fn nack(&self) -> BoxFuture<'_, Result<(), BrokerError>> {
        Box::pin(async move {
            let msg = self.msg.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(m) = msg {
                m.ack_with(jetstream::AckKind::Nak(None))
                    .await
                    .map_err(|e| BrokerError::Protocol(format!("nats nak failed: {e}")))?;
            }
            Ok(())
        })
    }
}

/// Production durable event broker backed by NATS JetStream.
pub struct NatsJetStreamBroker {
    client: async_nats::Client,
    jetstream: jetstream::Context,
}

impl NatsJetStreamBroker {
    /// Connect to NATS at `url` (e.g. `nats://arkhe-nats:4222`) and ensure both
    /// `ARKHE_BILLING_METER` and `ARKHE_BILLING_ENTITLEMENTS` JetStream streams exist.
    pub async fn connect(url: &str) -> Result<Self, BrokerError> {
        let client = async_nats::connect(url)
            .await
            .map_err(|e| BrokerError::Unavailable(format!("nats connect failed: {e}")))?;
        let jetstream = jetstream::new(client.clone());

        jetstream
            .get_or_create_stream(StreamConfig {
                name: METER_STREAM_NAME.to_string(),
                subjects: vec![BILLING_METER_EVENTS_TOPIC.to_string()],
                retention: RetentionPolicy::Limits,
                storage: StorageType::File,
                max_age: Duration::from_secs(7 * 24 * 3600),
                duplicate_window: Duration::from_secs(24 * 3600),
                ..Default::default()
            })
            .await
            .map_err(|e| {
                BrokerError::Protocol(format!("failed to ensure {METER_STREAM_NAME} stream: {e}"))
            })?;

        jetstream
            .get_or_create_stream(StreamConfig {
                name: ENTITLEMENT_STREAM_NAME.to_string(),
                subjects: vec![BILLING_ENTITLEMENT_UPDATES_TOPIC.to_string()],
                retention: RetentionPolicy::Limits,
                storage: StorageType::File,
                max_age: Duration::from_secs(24 * 3600),
                duplicate_window: Duration::from_secs(3600),
                ..Default::default()
            })
            .await
            .map_err(|e| {
                BrokerError::Protocol(format!(
                    "failed to ensure {ENTITLEMENT_STREAM_NAME} stream: {e}"
                ))
            })?;

        Ok(Self { client, jetstream })
    }
}

impl BillingEventBroker for NatsJetStreamBroker {
    fn publish_meter_event<'a>(
        &'a self,
        event: &'a MeterUsageEvent,
    ) -> BoxFuture<'a, Result<(), BrokerError>> {
        Box::pin(async move {
            let payload = serde_json::to_vec(event)
                .map_err(|e| BrokerError::Serialization(e.to_string()))?;
            let mut headers = async_nats::HeaderMap::new();
            headers.insert("Nats-Msg-Id", event.dedup_id().as_str());
            let ack_future = self
                .jetstream
                .publish_with_headers(BILLING_METER_EVENTS_TOPIC, headers, payload.into())
                .await
                .map_err(|e| BrokerError::Unavailable(format!("nats publish failed: {e}")))?;
            ack_future
                .await
                .map_err(|e| BrokerError::Unavailable(format!("nats publish ack failed: {e}")))?;
            Ok(())
        })
    }

    fn publish_entitlement_update<'a>(
        &'a self,
        event: &'a EntitlementUpdateEvent,
    ) -> BoxFuture<'a, Result<(), BrokerError>> {
        Box::pin(async move {
            let payload = serde_json::to_vec(event)
                .map_err(|e| BrokerError::Serialization(e.to_string()))?;
            let mut headers = async_nats::HeaderMap::new();
            headers.insert("Nats-Msg-Id", event.event_id.as_str());
            let ack_future = self
                .jetstream
                .publish_with_headers(BILLING_ENTITLEMENT_UPDATES_TOPIC, headers, payload.into())
                .await
                .map_err(|e| BrokerError::Unavailable(format!("nats publish failed: {e}")))?;
            ack_future
                .await
                .map_err(|e| BrokerError::Unavailable(format!("nats publish ack failed: {e}")))?;
            Ok(())
        })
    }

    fn subscribe_meter_events<'a>(
        &'a self,
        consumer_group: &'a str,
    ) -> BoxFuture<'a, Result<BoxStream<BrokerMessage<MeterUsageEvent>>, BrokerError>> {
        let durable_name = consumer_group.to_string();
        Box::pin(async move {
            let stream = self
                .jetstream
                .get_stream(METER_STREAM_NAME)
                .await
                .map_err(|e| BrokerError::Protocol(format!("get stream failed: {e}")))?;
            let consumer = stream
                .get_or_create_consumer(
                    &durable_name,
                    PullConsumerConfig {
                        durable_name: Some(durable_name.clone()),
                        filter_subject: BILLING_METER_EVENTS_TOPIC.to_string(),
                        ack_policy: AckPolicy::Explicit,
                        deliver_policy: DeliverPolicy::All,
                        ..Default::default()
                    },
                )
                .await
                .map_err(|e| BrokerError::Protocol(format!("create consumer failed: {e}")))?;
            let messages = consumer
                .messages()
                .await
                .map_err(|e| BrokerError::Protocol(format!("consumer messages failed: {e}")))?;

            let mapped = messages.filter_map(|item| async move {
                match item {
                    Ok(msg) => match serde_json::from_slice::<MeterUsageEvent>(&msg.payload) {
                        Ok(ev) => Some(BrokerMessage::new(
                            ev,
                            Box::new(NatsAckHandle {
                                msg: Mutex::new(Some(msg)),
                            }),
                        )),
                        Err(err) => {
                            tracing::warn!(error = %err, "dropping malformed MeterUsageEvent payload");
                            let _ = msg.ack().await;
                            None
                        }
                    },
                    Err(err) => {
                        tracing::warn!(error = %err, "nats meter consumer stream error");
                        None
                    }
                }
            });
            Ok(Box::pin(mapped) as BoxStream<BrokerMessage<MeterUsageEvent>>)
        })
    }

    fn subscribe_entitlement_updates<'a>(
        &'a self,
        consumer_name: &'a str,
    ) -> BoxFuture<'a, Result<BoxStream<BrokerMessage<EntitlementUpdateEvent>>, BrokerError>> {
        let name = consumer_name.to_string();
        Box::pin(async move {
            let stream = self
                .jetstream
                .get_stream(ENTITLEMENT_STREAM_NAME)
                .await
                .map_err(|e| BrokerError::Protocol(format!("get stream failed: {e}")))?;
            let consumer = stream
                .create_consumer(PullConsumerConfig {
                    name: Some(name),
                    filter_subject: BILLING_ENTITLEMENT_UPDATES_TOPIC.to_string(),
                    ack_policy: AckPolicy::Explicit,
                    deliver_policy: DeliverPolicy::All,
                    ..Default::default()
                })
                .await
                .map_err(|e| BrokerError::Protocol(format!("create consumer failed: {e}")))?;
            let messages = consumer
                .messages()
                .await
                .map_err(|e| BrokerError::Protocol(format!("consumer messages failed: {e}")))?;

            let mapped = messages.filter_map(|item| async move {
                match item {
                    Ok(msg) => match serde_json::from_slice::<EntitlementUpdateEvent>(&msg.payload)
                    {
                        Ok(ev) => Some(BrokerMessage::new(
                            ev,
                            Box::new(NatsAckHandle {
                                msg: Mutex::new(Some(msg)),
                            }),
                        )),
                        Err(err) => {
                            tracing::warn!(error = %err, "dropping malformed EntitlementUpdateEvent payload");
                            let _ = msg.ack().await;
                            None
                        }
                    },
                    Err(err) => {
                        tracing::warn!(error = %err, "nats entitlement consumer stream error");
                        None
                    }
                }
            });
            Ok(Box::pin(mapped) as BoxStream<BrokerMessage<EntitlementUpdateEvent>>)
        })
    }

    fn health_check(&self) -> BoxFuture<'_, Result<(), BrokerError>> {
        Box::pin(async move {
            self.client
                .flush()
                .await
                .map_err(|e| BrokerError::Unavailable(format!("nats flush failed: {e}")))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn entitlement_cache_blocks_canceled_unpaid_and_enforces_monotonic_updates() {
        let cache = EntitlementCache::new();
        let t1 = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
        let t2 = Utc.with_ymd_and_hms(2026, 12, 1, 12, 1, 0).unwrap();

        assert_eq!(cache.check("acme"), EntitlementDecision::Unknown);

        assert!(cache.apply_update(&EntitlementUpdateEvent {
            schema: ENTITLEMENT_UPDATE_SCHEMA.into(),
            event_id: "evt_1".into(),
            tenant_id: "acme".into(),
            plan_tier: "pro".into(),
            status: "active".into(),
            stripe_customer_id: Some("cus_1".into()),
            stripe_subscription_id: Some("sub_1".into()),
            updated_at: t1,
        }));
        assert_eq!(
            cache.check("acme"),
            EntitlementDecision::Allowed {
                plan_tier: "pro".into(),
                status: "active".into()
            }
        );

        // Newer cancellation event blocks tenant.
        assert!(cache.apply_update(&EntitlementUpdateEvent {
            schema: ENTITLEMENT_UPDATE_SCHEMA.into(),
            event_id: "evt_2".into(),
            tenant_id: "acme".into(),
            plan_tier: "pro".into(),
            status: "canceled".into(),
            stripe_customer_id: Some("cus_1".into()),
            stripe_subscription_id: Some("sub_1".into()),
            updated_at: t2,
        }));
        assert_eq!(
            cache.check("acme"),
            EntitlementDecision::Denied {
                status: "canceled".into()
            }
        );

        // Stale out-of-order event (t1 < t2) must NOT re-enable canceled tenant.
        assert!(!cache.apply_update(&EntitlementUpdateEvent {
            schema: ENTITLEMENT_UPDATE_SCHEMA.into(),
            event_id: "evt_stale".into(),
            tenant_id: "acme".into(),
            plan_tier: "pro".into(),
            status: "active".into(),
            stripe_customer_id: Some("cus_1".into()),
            stripe_subscription_id: Some("sub_1".into()),
            updated_at: t1,
        }));
        assert_eq!(
            cache.check("acme"),
            EntitlementDecision::Denied {
                status: "canceled".into()
            }
        );
    }

    #[tokio::test]
    async fn in_memory_broker_redelivers_unacked_messages_after_consumer_crash() {
        let broker = Arc::new(InMemoryBroker::new());
        let ev = MeterUsageEvent::new_now(
            "acme".into(),
            "acme-prod".into(),
            "idem-crash-1".into(),
            "aa".repeat(32),
            "PASS".into(),
        );
        broker.publish_meter_event(&ev).await.unwrap();
        // Duplicate publish with same (tenant_id, idempotency_key) is deduplicated.
        broker.publish_meter_event(&ev).await.unwrap();
        assert_eq!(broker.published_meter_count(), 1);

        // Consumer 1 receives the message and crashes (drops without acking).
        {
            let mut stream1 = broker
                .subscribe_meter_events(DEFAULT_METER_CONSUMER_GROUP)
                .await
                .unwrap();
            let msg = stream1.next().await.unwrap();
            assert_eq!(msg.payload.idempotency_key, "idem-crash-1");
            // Drop msg & stream1 without calling msg.ack().
        }
        assert_eq!(broker.unacked_meter_count(DEFAULT_METER_CONSUMER_GROUP), 1);

        // Consumer 2 restarts in the same consumer group and receives the redelivered message.
        let mut stream2 = broker
            .subscribe_meter_events(DEFAULT_METER_CONSUMER_GROUP)
            .await
            .unwrap();
        let msg2 = stream2.next().await.unwrap();
        assert_eq!(msg2.payload.idempotency_key, "idem-crash-1");
        msg2.ack().await.unwrap();
        assert_eq!(broker.unacked_meter_count(DEFAULT_METER_CONSUMER_GROUP), 0);
    }

    #[tokio::test]
    async fn meter_publisher_enforces_fail_closed_and_bounded_spill_with_drain() {
        let broker = Arc::new(InMemoryBroker::new());
        broker.set_reachable(false);

        let ev1 = MeterUsageEvent::new_now(
            "acme".into(),
            "acme-prod".into(),
            "idem-spill-1".into(),
            "11".repeat(32),
            "PASS".into(),
        );
        let ev2 = MeterUsageEvent::new_now(
            "acme".into(),
            "acme-prod".into(),
            "idem-spill-2".into(),
            "22".repeat(32),
            "PASS".into(),
        );

        // 1. Fail-closed rejects immediately when broker is unreachable.
        let fail_closed = MeterPublisher::new(broker.clone(), BrokerOutagePolicy::FailClosed);
        assert!(fail_closed.publish(&ev1).await.is_err());

        // 2. Bounded spill accepts up to max_events=1, then fails closed on the 2nd event.
        let spill_path = std::env::temp_dir().join(format!(
            "arkhe-broker-spill-{}.jsonl",
            std::process::id()
        ));
        let _ = fs::remove_file(&spill_path);
        let spill_pub = MeterPublisher::new(
            broker.clone(),
            BrokerOutagePolicy::BoundedSpill {
                path: spill_path.clone(),
                max_events: 1,
            },
        );
        assert_eq!(
            spill_pub.publish(&ev1).await.unwrap(),
            PublishOutcome::Spilled { pending_count: 1 }
        );
        assert!(spill_pub.publish(&ev2).await.is_err());

        // 3. Broker recovers -> drain_spill flushes ev1 and clears spill file.
        broker.set_reachable(true);
        assert_eq!(spill_pub.drain_spill().await.unwrap(), 1);
        assert_eq!(broker.published_meter_count(), 1);
        assert!(!spill_path.exists());
    }
}
