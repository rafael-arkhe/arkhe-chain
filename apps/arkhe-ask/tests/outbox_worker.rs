use arkhe_ask::{
    events::{
        compute_backoff_delay, drain_outbox_worker, spawn_outbox_worker, OutboxCycleMetrics,
        OutboxWorkerBackend, OutboxWorkerConfig,
    },
    providers::{EchoProvider, InMemoryStore},
    router,
};
use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};
use tokio::sync::Notify;
use tower::ServiceExt;
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::{
    layer::{Context, SubscriberExt},
    util::SubscriberInitExt,
    Layer,
};

#[derive(Clone, Default)]
struct CapturedEvents(Arc<Mutex<Vec<(Level, String)>>>);

struct EventRecorder(CapturedEvents);

impl<S: Subscriber> Layer<S> for EventRecorder {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let mut msg = String::new();
        struct Visitor<'a>(&'a mut String);
        impl tracing::field::Visit for Visitor<'_> {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if !self.0.is_empty() {
                    self.0.push(' ');
                }
                self.0.push_str(&format!("{}={:?}", field.name(), value));
            }
        }
        event.record(&mut Visitor(&mut msg));
        self.0
             .0
            .lock()
            .unwrap()
            .push((*event.metadata().level(), msg));
    }
}

fn captured_events() -> CapturedEvents {
    static CAPTURED: OnceLock<CapturedEvents> = OnceLock::new();
    CAPTURED
        .get_or_init(|| {
            let events = CapturedEvents::default();
            let _ = tracing_subscriber::registry()
                .with(EventRecorder(events.clone()))
                .try_init();
            events
        })
        .clone()
}

struct ScriptedBackend {
    connect_calls: AtomicUsize,
    cycle_calls: AtomicUsize,
    succeeded: Arc<Notify>,
}

#[async_trait]
impl OutboxWorkerBackend for ScriptedBackend {
    type Connection = ();

    async fn connect(&self) -> Result<Self::Connection, String> {
        let n = self.connect_calls.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            Err("simulated kafka broker unavailable".into())
        } else {
            Ok(())
        }
    }

    async fn run_cycle(&self, _conn: &Self::Connection) -> Result<OutboxCycleMetrics, String> {
        let n = self.cycle_calls.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            Err("simulated kafka publish timeout".into())
        } else {
            self.succeeded.notify_one();
            arkhe_ask::telemetry::record_kafka_poison_pill("unadmitted_event");
            Ok(OutboxCycleMetrics {
                pending_rows: Some(7),
                consumer_lag: Some(3),
                quarantine_rows: Some(2),
            })
        }
    }
}

struct WedgedBackend {
    entered: Arc<Notify>,
}

#[async_trait]
impl OutboxWorkerBackend for WedgedBackend {
    type Connection = ();

    async fn connect(&self) -> Result<Self::Connection, String> {
        Ok(())
    }

    async fn run_cycle(&self, _conn: &Self::Connection) -> Result<OutboxCycleMetrics, String> {
        self.entered.notify_one();
        std::future::pending::<()>().await;
        Ok(OutboxCycleMetrics::default())
    }
}

#[test]
fn compute_backoff_delay_is_exponential_jittered_and_capped() {
    let initial = Duration::from_millis(100);
    let max = Duration::from_millis(800);

    let d0 = compute_backoff_delay(0, initial, max, 1);
    let d1 = compute_backoff_delay(1, initial, max, 1);
    let d2 = compute_backoff_delay(2, initial, max, 1);
    let d10 = compute_backoff_delay(10, initial, max, 1);

    // Attempt 0: base = 100ms -> [50ms, 100ms]
    assert!(d0 >= Duration::from_millis(50) && d0 <= Duration::from_millis(100));
    // Attempt 1: base = 200ms -> [100ms, 200ms]
    assert!(d1 >= Duration::from_millis(100) && d1 <= Duration::from_millis(200));
    // Attempt 2: base = 400ms -> [200ms, 400ms]
    assert!(d2 >= Duration::from_millis(200) && d2 <= Duration::from_millis(400));
    // Attempt 10: capped at max = 800ms -> [400ms, 800ms]
    assert!(d10 >= Duration::from_millis(400) && d10 <= max);

    // Different jitter seeds produce distinct delays within the same cap window.
    let samples: std::collections::HashSet<u128> = (0..16)
        .map(|seed| compute_backoff_delay(3, initial, max, seed).as_nanos())
        .collect();
    assert!(samples.len() > 1, "expected jitter across seeds");
}

#[tokio::test]
async fn outbox_worker_retries_with_backoff_logs_via_tracing_updates_metrics_and_drains_cleanly() {
    let events = captured_events();
    let app = router(
        Box::new(InMemoryStore { chunks: vec![] }),
        Box::new(EchoProvider),
    );

    let succeeded = Arc::new(Notify::new());
    let backend = Arc::new(ScriptedBackend {
        connect_calls: AtomicUsize::new(0),
        cycle_calls: AtomicUsize::new(0),
        succeeded: Arc::clone(&succeeded),
    });

    let config = OutboxWorkerConfig {
        initial_backoff: Duration::from_millis(20),
        max_backoff: Duration::from_millis(80),
        idle_poll: Duration::from_millis(20),
        drain_timeout: Duration::from_secs(2),
    };

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let started = Instant::now();
    let handle = spawn_outbox_worker(Arc::clone(&backend), config, shutdown_rx);

    tokio::time::timeout(Duration::from_secs(5), succeeded.notified())
        .await
        .expect("worker should succeed after connect and cycle retries");

    // Two backoff intervals (attempt 0 >= 10ms, attempt 1 >= 20ms) must have elapsed.
    assert!(
        started.elapsed() >= Duration::from_millis(25),
        "expected exponential backoff delay between failures, elapsed={:?}",
        started.elapsed()
    );

    let _ = shutdown_tx.send(true);
    let drained = drain_outbox_worker(handle, config.drain_timeout).await;
    assert!(
        drained,
        "outbox worker should drain cleanly on watch signal"
    );

    let response = app
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let rendered = String::from_utf8(body.to_vec()).unwrap();

    assert!(
        rendered.contains("arkhe_outbox_pending_rows 7"),
        "missing pending rows gauge in /metrics:\n{rendered}"
    );
    assert!(
        rendered.contains("arkhe_kafka_consumer_offset_lag 3"),
        "missing kafka lag gauge in /metrics:\n{rendered}"
    );
    assert!(
        rendered.contains("arkhe_outbox_worker_retries_total{stage=\"connect\"} 1"),
        "missing connect retry counter in /metrics:\n{rendered}"
    );
    assert!(
        rendered.contains("arkhe_outbox_worker_retries_total{stage=\"cycle\"} 1"),
        "missing cycle retry counter in /metrics:\n{rendered}"
    );
    assert!(
        rendered.contains("arkhe_kafka_poison_pills_total{reason=\"unadmitted_event\"} 1"),
        "missing poison pill counter in /metrics:\n{rendered}"
    );
    assert!(
        rendered.contains("arkhe_kafka_quarantine_rows 2"),
        "missing quarantine rows gauge in /metrics:\n{rendered}"
    );
    assert!(!rendered.contains("tenant_id="));
    assert!(!rendered.contains("event_id="));

    let logged = events.0.lock().unwrap().clone();
    assert!(
        logged
            .iter()
            .any(|(lvl, msg)| *lvl == Level::WARN
                && msg.contains("simulated kafka broker unavailable")),
        "expected WARN tracing event for connect retry, got: {logged:?}"
    );
    assert!(
        logged
            .iter()
            .any(|(lvl, msg)| *lvl == Level::ERROR
                && msg.contains("simulated kafka publish timeout")),
        "expected ERROR tracing event for cycle failure, got: {logged:?}"
    );
}

#[tokio::test]
async fn drain_outbox_worker_bounds_wedged_worker_with_timeout() {
    let entered = Arc::new(Notify::new());
    let backend = Arc::new(WedgedBackend {
        entered: Arc::clone(&entered),
    });
    let config = OutboxWorkerConfig {
        initial_backoff: Duration::from_millis(10),
        max_backoff: Duration::from_millis(50),
        idle_poll: Duration::from_millis(10),
        drain_timeout: Duration::from_millis(80),
    };
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = spawn_outbox_worker(backend, config, shutdown_rx);

    entered.notified().await;
    let _ = shutdown_tx.send(true);
    let start = Instant::now();
    let drained = drain_outbox_worker(handle, config.drain_timeout).await;
    assert!(!drained, "wedged worker must time out rather than hang");
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "drain timeout did not bound shutdown: {:?}",
        start.elapsed()
    );
}

struct PoisonPillBackend {
    connect_calls: AtomicUsize,
    cycle_calls: AtomicUsize,
    halted: Arc<Notify>,
    relay_ready: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait]
impl OutboxWorkerBackend for PoisonPillBackend {
    type Connection = ();

    async fn connect(&self) -> Result<Self::Connection, String> {
        self.connect_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn run_cycle(&self, _conn: &Self::Connection) -> Result<OutboxCycleMetrics, String> {
        unreachable!("spawn_outbox_worker must invoke run_cycle_classified")
    }

    async fn run_cycle_classified(
        &self,
        _conn: &Self::Connection,
    ) -> Result<OutboxCycleMetrics, arkhe_ask::events::OutboxCycleError> {
        self.cycle_calls.fetch_add(1, Ordering::SeqCst);
        self.relay_ready.store(false, Ordering::Release);
        self.halted.notify_one();
        Err(arkhe_ask::events::OutboxCycleError::poison_pill(
            arkhe_ask::events::PoisonPillReason::KeyMismatch,
            "Kafka key and event id differ",
        ))
    }
}

#[tokio::test]
async fn outbox_worker_latches_halted_on_poison_pill_updates_metrics_and_stops_reconnecting() {
    let app = router(
        Box::new(InMemoryStore { chunks: vec![] }),
        Box::new(EchoProvider),
    );
    let halted = Arc::new(Notify::new());
    let relay_ready = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let backend = Arc::new(PoisonPillBackend {
        connect_calls: AtomicUsize::new(0),
        cycle_calls: AtomicUsize::new(0),
        halted: Arc::clone(&halted),
        relay_ready: Arc::clone(&relay_ready),
    });

    let config = OutboxWorkerConfig {
        initial_backoff: Duration::from_millis(10),
        max_backoff: Duration::from_millis(20),
        idle_poll: Duration::from_millis(10),
        drain_timeout: Duration::from_secs(2),
    };

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = spawn_outbox_worker(Arc::clone(&backend), config, shutdown_rx);

    tokio::time::timeout(Duration::from_secs(2), halted.notified())
        .await
        .expect("worker should encounter poison pill");

    // Wait longer than multiple backoff/poll intervals to confirm no reconnect storm occurs.
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        backend.connect_calls.load(Ordering::SeqCst),
        1,
        "poison-pill latch must stop further Kafka reconnect attempts"
    );
    assert_eq!(
        backend.cycle_calls.load(Ordering::SeqCst),
        1,
        "poison-pill latch must stop further cycle retries"
    );
    assert!(
        !relay_ready.load(Ordering::Acquire),
        "relay_ready must remain false while consumer is halted"
    );

    let response = app
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let rendered = String::from_utf8(body.to_vec()).unwrap();

    assert!(
        rendered.contains("arkhe_kafka_poison_pills_total{reason=\"key_mismatch\"} 1"),
        "missing poison pill counter in /metrics:\n{rendered}"
    );
    assert!(
        rendered.contains("arkhe_kafka_consumer_halted 1"),
        "missing halted consumer gauge in /metrics:\n{rendered}"
    );
    assert!(!rendered.contains("tenant_id="));
    assert!(!rendered.contains("event_id="));

    // Worker stays latched until shutdown and then exits cleanly.
    let _ = shutdown_tx.send(true);
    let drained = drain_outbox_worker(handle, config.drain_timeout).await;
    assert!(
        drained,
        "halted outbox worker must exit cleanly on shutdown signal"
    );
}

struct PoisonPillDriver {
    connect_calls: AtomicUsize,
    tick_calls: AtomicUsize,
    halted: Arc<Notify>,
}

struct SharedPoisonPillDriver(Arc<PoisonPillDriver>);

#[async_trait]
impl arkhe_ask::events::OutboxWorkerDriver for SharedPoisonPillDriver {
    type Session = ();

    async fn connect(&self) -> Result<Self::Session, String> {
        self.0.connect_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn tick(
        &self,
        _session: &Self::Session,
    ) -> Result<arkhe_ask::events::OutboxTickMetrics, String> {
        unreachable!("run_outbox_worker must invoke tick_classified")
    }

    async fn tick_classified(
        &self,
        _session: &Self::Session,
    ) -> Result<arkhe_ask::events::OutboxTickMetrics, arkhe_ask::events::OutboxCycleError> {
        self.0.tick_calls.fetch_add(1, Ordering::SeqCst);
        self.0.halted.notify_one();
        Err(arkhe_ask::events::OutboxCycleError::poison_pill(
            arkhe_ask::events::PoisonPillReason::Tombstone,
            "Kafka tombstone is not a proof event",
        ))
    }
}

#[tokio::test]
async fn run_outbox_worker_latches_halted_on_poison_pill_and_exits_on_shutdown() {
    let halted = Arc::new(Notify::new());
    let driver = Arc::new(PoisonPillDriver {
        connect_calls: AtomicUsize::new(0),
        tick_calls: AtomicUsize::new(0),
        halted: Arc::clone(&halted),
    });
    let backoff =
        arkhe_supervisor::BackoffPolicy::new(Duration::from_millis(10), Duration::from_millis(20));
    let mut supervisor = arkhe_supervisor::WorkerSupervisor::new(Duration::from_secs(2));
    let worker_driver = SharedPoisonPillDriver(Arc::clone(&driver));
    supervisor.spawn("proof_outbox", move |shutdown| async move {
        arkhe_ask::events::run_outbox_worker(
            worker_driver,
            Duration::from_millis(10),
            backoff,
            shutdown,
        )
        .await;
    });

    tokio::time::timeout(Duration::from_secs(2), halted.notified())
        .await
        .expect("supervised worker should encounter poison pill");

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(driver.connect_calls.load(Ordering::SeqCst), 1);
    assert_eq!(driver.tick_calls.load(Ordering::SeqCst), 1);

    let report = supervisor.drain().await;
    assert!(
        report.is_clean(),
        "halted supervised worker must drain cleanly on shutdown, got {report:?}"
    );
}

struct SpyCursorStore {
    expected_topic: String,
    cursors: std::collections::HashMap<i32, i64>,
    query_calls: AtomicUsize,
}

#[async_trait]
impl arkhe_ask::events::KafkaCursorStore for SpyCursorStore {
    async fn fetch_topic_cursors(
        &self,
        topic: &str,
    ) -> Result<std::collections::HashMap<i32, i64>, String> {
        assert_eq!(topic, self.expected_topic);
        self.query_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.cursors.clone())
    }
}

struct DelayedPartitionClient {
    latest: i64,
    delay: Duration,
    in_flight: Arc<AtomicUsize>,
    peak_in_flight: Arc<AtomicUsize>,
}

#[async_trait]
impl arkhe_ask::events::KafkaPartitionOffsetClient for DelayedPartitionClient {
    async fn latest_offset(&self) -> Result<i64, String> {
        let active = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_in_flight.fetch_max(active, Ordering::SeqCst);
        tokio::time::sleep(self.delay).await;
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        Ok(self.latest)
    }
}

#[tokio::test]
async fn outbox_lag_check_batches_cursors_and_runs_partition_offsets_concurrently() {
    let app = router(
        Box::new(InMemoryStore { chunks: vec![] }),
        Box::new(EchoProvider),
    );

    // P = 8 partitions with mixed cursor states:
    // - present cursors with positive lag (0, 4, 6)
    // - caught-up cursor with zero lag (1, 5)
    // - cursor ahead of latest offset clamped to 0 (2)
    // - missing cursors defaulting to offset 0 (3, 7)
    let cursors =
        std::collections::HashMap::from([(0, 10), (1, 20), (2, 30), (4, 100), (5, 0), (6, 40)]);
    let latest_by_partition = [
        (0, 15, 5u64),
        (1, 20, 0),
        (2, 25, 0),
        (3, 7, 7),
        (4, 112, 12),
        (5, 0, 0),
        (6, 49, 9),
        (7, 11, 11),
    ];

    let cursor_store = SpyCursorStore {
        expected_topic: "arkhe.proofs.v1".into(),
        cursors,
        query_calls: AtomicUsize::new(0),
    };
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak_in_flight = Arc::new(AtomicUsize::new(0));

    let mut partitions = std::collections::BTreeMap::new();
    for &(pid, latest, _) in &latest_by_partition {
        partitions.insert(
            pid,
            Arc::new(DelayedPartitionClient {
                latest,
                delay: Duration::from_millis(20),
                in_flight: Arc::clone(&in_flight),
                peak_in_flight: Arc::clone(&peak_in_flight),
            }),
        );
    }

    let started = Instant::now();
    let total_lag = arkhe_ask::events::compute_kafka_offset_lag(
        &cursor_store,
        "arkhe.proofs.v1",
        &partitions,
        arkhe_ask::events::DEFAULT_KAFKA_OFFSET_LAG_TIMEOUT,
        arkhe_ask::events::DEFAULT_KAFKA_OFFSET_LAG_CONCURRENCY,
    )
    .await
    .expect("concurrent lag check should succeed");
    let elapsed = started.elapsed();

    let query_calls = cursor_store.query_calls.load(Ordering::SeqCst);
    let peak = peak_in_flight.load(Ordering::SeqCst);
    eprintln!(
        "lag_check_measurement: partitions={} cursor_queries={} elapsed_ms={} peak_in_flight={} total_lag={}",
        partitions.len(),
        query_calls,
        elapsed.as_millis(),
        peak,
        total_lag
    );

    assert_eq!(
        total_lag, 44,
        "aggregate lag must match exact sum of per-partition non-negative lags"
    );
    assert_eq!(
        query_calls, 1,
        "lag check must fetch all topic cursors in exactly one query per tick"
    );
    assert!(
        peak > 1,
        "expected concurrent per-partition Kafka offset RPCs, peak_in_flight={peak}"
    );
    assert!(
        elapsed < Duration::from_millis(60),
        "expected concurrent P=8 x 20ms lag check under 60ms, elapsed={elapsed:?}"
    );

    let response = app
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let rendered = String::from_utf8(body.to_vec()).unwrap();

    for &(pid, _, expected_lag) in &latest_by_partition {
        let needle = format!(
            "arkhe_kafka_consumer_partition_offset_lag{{partition=\"{pid}\"}} {expected_lag}"
        );
        assert!(
            rendered.contains(&needle),
            "missing expected per-partition lag gauge `{needle}` in /metrics:\n{rendered}"
        );
    }
}
