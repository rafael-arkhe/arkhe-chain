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
            Ok(OutboxCycleMetrics {
                pending_rows: Some(7),
                consumer_lag: Some(3),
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

    let heartbeat_path = std::env::temp_dir().join(format!(
        "arkhe-ask-outbox-heartbeat-{}.txt",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&heartbeat_path);

    let config = OutboxWorkerConfig {
        initial_backoff: Duration::from_millis(20),
        max_backoff: Duration::from_millis(80),
        idle_poll: Duration::from_millis(20),
        drain_timeout: Duration::from_secs(2),
        heartbeat_file: Some(heartbeat_path.clone()),
    };
    let drain_timeout = config.drain_timeout;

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
    let drained = drain_outbox_worker(handle, drain_timeout).await;
    assert!(
        drained,
        "outbox worker should drain cleanly on watch signal"
    );
    let heartbeat_raw = std::fs::read_to_string(&heartbeat_path)
        .expect("healthy outbox cycle should write heartbeat file");
    assert!(
        heartbeat_raw.trim().parse::<u64>().unwrap_or(0) > 0,
        "expected unix timestamp in heartbeat file, got: {heartbeat_raw:?}"
    );
    let _ = std::fs::remove_file(&heartbeat_path);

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
        heartbeat_file: None,
    };
    let drain_timeout = config.drain_timeout;
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = spawn_outbox_worker(backend, config, shutdown_rx);

    entered.notified().await;
    let _ = shutdown_tx.send(true);
    let start = Instant::now();
    let drained = drain_outbox_worker(handle, drain_timeout).await;
    assert!(!drained, "wedged worker must time out rather than hang");
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "drain timeout did not bound shutdown: {:?}",
        start.elapsed()
    );
}
