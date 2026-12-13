use arkhe_barrier::preempt::{PreemptionDriver, PreemptionTarget, TerminationResult};
use arkhe_broker_daemon::{
    config::current_effective_uid,
    kill_switch::{
        send_unix_command, serve_unix_socket_with_shutdown, KillSwitchCommand, KillSwitchController,
    },
    queue::InMemoryBrokerDispatchStore,
    reconciler::{ProviderIdempotencyClient, ProviderQueryOutcome, ReconcilerWorker},
};
use arkhe_core::Digest32;
use arkhe_kernel::broker_sqlite::InitialKillSwitchMode;
use arkhe_state::Kind as StateKind;
use arkhe_supervisor::WorkerSupervisor;
use async_trait::async_trait;
use std::{
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-broker-supervisor-{}-{}-{}",
        label,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct NoopPreemptionDriver;

impl PreemptionDriver for NoopPreemptionDriver {
    fn terminate(&self, _target: &PreemptionTarget) -> TerminationResult {
        TerminationResult::Terminated
    }
}

struct CountingProviderClient {
    queries: AtomicUsize,
}

#[async_trait]
impl ProviderIdempotencyClient for CountingProviderClient {
    async fn query_idempotency(
        &self,
        _caller: &str,
        _operation_id: Digest32,
        _action: &str,
        _scope: &str,
    ) -> Result<ProviderQueryOutcome, String> {
        self.queries.fetch_add(1, Ordering::SeqCst);
        Ok(ProviderQueryOutcome::StillPending)
    }
}

#[cfg(unix)]
#[tokio::test]
async fn sigterm_drains_reconcile_task_and_ks_task_preserving_fail_closed_kill_switch() {
    let dir = temp_dir("sigterm-drain");
    let uid = current_effective_uid().unwrap();
    let ks_socket = dir.join("kill-switch.sock");
    let ks_db = dir.join("kill-switch.sqlite");
    let state_path = dir.join("state");

    let kill_switch = Arc::new(
        KillSwitchController::open(&ks_db, InitialKillSwitchMode::Halted)
            .expect("open persisted kill switch"),
    );
    // Verify fail-closed initial Halted invariant.
    assert!(kill_switch.check().is_err());

    let driver: Arc<dyn PreemptionDriver> = Arc::new(NoopPreemptionDriver);
    let store = Arc::new(InMemoryBrokerDispatchStore::default());
    let provider = Arc::new(CountingProviderClient {
        queries: AtomicUsize::new(0),
    });
    let reconciler = Arc::new(ReconcilerWorker::new(
        store,
        provider,
        StateKind::Atomic,
        state_path,
        2,
    ));

    let mut supervisor = WorkerSupervisor::new(Duration::from_secs(3));

    let ks_task = serve_unix_socket_with_shutdown(
        &ks_socket,
        vec![uid],
        Arc::clone(&kill_switch),
        driver,
        supervisor.shutdown_token(),
    )
    .await
    .expect("bind kill-switch Unix socket");
    supervisor.track("ks_task", ks_task);
    reconciler
        .clone()
        .spawn_supervised(&mut supervisor, Duration::from_millis(25));

    // Confirm kill-switch socket is live and serving authenticated peer requests before shutdown.
    let status = send_unix_command(&ks_socket, &KillSwitchCommand::Status)
        .await
        .expect("kill-switch status command should succeed before shutdown");
    assert!(status.ok);
    assert!(status.engaged);

    // Send real Unix SIGTERM to trigger WorkerSupervisor shutdown and drain both workers.
    let pid = std::process::id().to_string();
    let sender = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let res = std::process::Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .expect("send SIGTERM to self");
        assert!(res.success());
    });

    let report = tokio::time::timeout(
        Duration::from_secs(5),
        supervisor.wait_for_shutdown_and_drain(),
    )
    .await
    .expect("supervisor should drain within timeout after SIGTERM");
    sender.await.unwrap();

    assert!(report.is_clean(), "expected clean drain, got {report:?}");
    assert!(
        report.completed.contains(&"ks_task".to_string()),
        "ks_task missing from completed: {:?}",
        report.completed
    );
    assert!(
        report.completed.contains(&"reconcile_task".to_string()),
        "reconcile_task missing from completed: {:?}",
        report.completed
    );

    // After drain, kill-switch fail-closed invariant remains intact.
    assert!(kill_switch.check().is_err());

    let _ = fs::remove_dir_all(&dir);
}
