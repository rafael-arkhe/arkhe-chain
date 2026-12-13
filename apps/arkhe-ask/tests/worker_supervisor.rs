use arkhe_ask::{
    events::{run_outbox_worker, OutboxTickMetrics, OutboxWorkerDriver},
    providers::{EchoProvider, InMemoryStore},
    router,
};
use arkhe_supervisor::{BackoffPolicy, WorkerSupervisor};
use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use std::io;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::fmt::MakeWriter;

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogBuffer {
    type Writer = LogBuffer;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

struct MockOutboxDriver {
    connect_failures_remaining: AtomicUsize,
    relay_failures_remaining: AtomicUsize,
    connect_times: Mutex<Vec<Instant>>,
    ticks_completed: AtomicUsize,
    in_flight_started: Arc<Notify>,
    release_in_flight: Arc<Notify>,
    ready_for_shutdown: Arc<Notify>,
}

#[derive(Clone)]
struct SharedMockDriver(Arc<MockOutboxDriver>);

#[async_trait]
impl OutboxWorkerDriver for SharedMockDriver {
    type Session = ();

    #[allow(deprecated)]
    async fn connect(&self) -> Result<Self::Session, String> {
        self.0.connect_times.lock().unwrap().push(Instant::now());
        if self
            .0
            .connect_failures_remaining
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
            .is_ok()
        {
            return Err("mock kafka broker unreachable".into());
        }
        Ok(())
    }

    #[allow(deprecated)]
    async fn tick(&self, _session: &Self::Session) -> Result<OutboxTickMetrics, String> {
        if self
            .0
            .relay_failures_remaining
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
            .is_ok()
        {
            return Err("mock kafka publish timeout".into());
        }
        let n = self.0.ticks_completed.fetch_add(1, Ordering::SeqCst) + 1;
        if n == 1 {
            // Signal ready after first healthy tick emits metrics.
            self.0.ready_for_shutdown.notify_waiters();
            return Ok(OutboxTickMetrics {
                pending_outbox_rows: 7,
                kafka_offset_lag: 3,
                quarantine_rows: 1,
            });
        }
        // Second tick simulates an in-flight relay that must finish during graceful drain.
        self.0.in_flight_started.notify_waiters();
        self.0.release_in_flight.notified().await;
        Ok(OutboxTickMetrics {
            pending_outbox_rows: 0,
            kafka_offset_lag: 0,
            quarantine_rows: 0,
        })
    }
}

#[tokio::test]
async fn outbox_worker_drains_gracefully_with_backoff_tracing_and_metrics() {
    // Initialize the Prometheus recorder by constructing the instrumented router.
    let app = router(
        Box::new(InMemoryStore { chunks: vec![] }),
        Box::new(EchoProvider),
    );

    let log_buf = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(log_buf.clone())
        .finish();

    let driver = Arc::new(MockOutboxDriver {
        connect_failures_remaining: AtomicUsize::new(2),
        relay_failures_remaining: AtomicUsize::new(1),
        connect_times: Mutex::new(Vec::new()),
        ticks_completed: AtomicUsize::new(0),
        in_flight_started: Arc::new(Notify::new()),
        release_in_flight: Arc::new(Notify::new()),
        ready_for_shutdown: Arc::new(Notify::new()),
    });

    let backoff = BackoffPolicy::new(Duration::from_millis(25), Duration::from_millis(120))
        .with_multiplier(2.0)
        .with_jitter_ratio(0.0);

    let mut supervisor = WorkerSupervisor::new(Duration::from_secs(3));
    let worker_driver = SharedMockDriver(Arc::clone(&driver));
    let worker_sub = subscriber;

    supervisor.spawn("proof_outbox", move |shutdown| async move {
        run_outbox_worker(worker_driver, Duration::from_millis(10), backoff, shutdown)
            .with_subscriber(worker_sub)
            .await;
    });

    // Wait until connect retries + relay retry + first healthy tick complete,
    // then wait for the second tick to enter in-flight state before triggering shutdown.
    tokio::time::timeout(Duration::from_secs(3), driver.in_flight_started.notified())
        .await
        .expect("worker should reach second in-flight tick after retries");

    // Scrape /metrics while lag gauges are populated from the first healthy tick.
    let resp = app
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();

    assert!(
        body.contains("arkhe_ask_outbox_pending_rows"),
        "missing pending outbox gauge in /metrics:\n{body}"
    );
    assert!(
        body.contains("arkhe_ask_kafka_offset_lag"),
        "missing kafka offset lag gauge in /metrics:\n{body}"
    );
    assert!(
        body.contains("arkhe_ask_worker_retries_total"),
        "missing worker retries counter in /metrics:\n{body}"
    );
    assert!(
        body.contains("phase=\"connect\""),
        "missing connect retry label in /metrics:\n{body}"
    );
    assert!(
        body.contains("phase=\"relay\""),
        "missing relay retry label in /metrics:\n{body}"
    );
    assert!(
        !body.contains("tenant_id") && !body.contains("event_id"),
        "high-cardinality labels leaked into /metrics:\n{body}"
    );

    // Trigger graceful shutdown while second tick is in flight, then release it.
    let release = Arc::clone(&driver.release_in_flight);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        release.notify_waiters();
    });

    let report = supervisor.drain().await;
    assert!(report.is_clean(), "expected clean drain, got {report:?}");
    assert_eq!(report.completed, vec!["proof_outbox".to_string()]);
    assert!(driver.ticks_completed.load(Ordering::SeqCst) >= 2);

    // Verify exponential backoff delays grew between connect attempts.
    let times = driver.connect_times.lock().unwrap();
    assert!(times.len() >= 3, "expected at least 3 connect attempts");
    let first_gap = times[1].saturating_duration_since(times[0]);
    let second_gap = times[2].saturating_duration_since(times[1]);
    assert!(
        second_gap >= first_gap,
        "expected exponential backoff growth: first={first_gap:?}, second={second_gap:?}"
    );

    // Verify structured JSON tracing logs captured connect and relay retry errors.
    let logs = String::from_utf8(log_buf.0.lock().unwrap().clone()).unwrap();
    assert!(
        logs.contains("Kafka connect failed; retrying with backoff"),
        "missing connect retry tracing log:\n{logs}"
    );
    assert!(
        logs.contains("proof outbox tick failed; reconnecting with backoff"),
        "missing relay retry tracing log:\n{logs}"
    );
    assert!(
        logs.contains("proof outbox worker drained cleanly"),
        "missing clean drain tracing log:\n{logs}"
    );
}
