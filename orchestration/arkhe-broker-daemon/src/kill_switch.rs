//! Global kill switch enforced over a restricted Unix domain socket
//! authenticated by OS peer credentials (`SO_PEERCRED` ->
//! `AuthenticatedOperator::from_os_peer`).
//!
//! Engaging the kill switch persists the state in `SqliteDispatchJournal`,
//! flips the atomic fast-path flag, and immediately invokes
//! `arkhe_barrier::preempt::preempt_target` for every active in-flight target.

use arkhe_barrier::preempt::{
    preempt_target, Preemption, PreemptionDriver, PreemptionPhase, PreemptionTarget,
};
use arkhe_core::Digest32;
use arkhe_kernel::broker_sqlite::{
    AuthenticatedOperator, GlobalKillSwitchState, InitialKillSwitchMode, SqliteDispatchJournal,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::Notify,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum KillSwitchCommand {
    Engage { reason: String },
    Disengage { reason: String },
    Status,
    Health,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillSwitchResponse {
    pub ok: bool,
    pub engaged: bool,
    pub operator: Option<String>,
    pub epoch: Option<u64>,
    pub preempted_operations: Vec<String>,
    pub error: Option<String>,
}

/// Thread-safe global kill-switch controller backed by `SqliteDispatchJournal`
/// and tracking active in-flight executions for immediate preemption.
pub struct KillSwitchController {
    journal: Mutex<SqliteDispatchJournal>,
    engaged: AtomicBool,
    in_flight: Mutex<HashMap<Digest32, (PreemptionTarget, PreemptionPhase)>>,
    preempt_notify: Notify,
}

impl KillSwitchController {
    pub fn open(db_path: &Path, initial_mode: InitialKillSwitchMode) -> Result<Self, String> {
        let journal = SqliteDispatchJournal::open_with_kill_switch_mode(db_path, initial_mode)?;
        let state = journal.global_kill_switch_state()?;
        Ok(Self {
            journal: Mutex::new(journal),
            engaged: AtomicBool::new(state.engaged),
            in_flight: Mutex::new(HashMap::new()),
            preempt_notify: Notify::new(),
        })
    }

    /// Fail-closed check invoked before claiming or dispatching work.
    pub fn check(&self) -> Result<(), String> {
        if self.engaged.load(Ordering::SeqCst) {
            return Err("kill_switch_engaged".into());
        }
        let guard = self.journal.lock().unwrap();
        let state = guard.global_kill_switch_state()?;
        if state.engaged {
            self.engaged.store(true, Ordering::SeqCst);
            return Err(format!("kill_switch_engaged: {}", state.reason));
        }
        Ok(())
    }

    pub fn is_engaged(&self) -> bool {
        self.engaged.load(Ordering::SeqCst)
    }

    pub fn state(&self) -> Result<GlobalKillSwitchState, String> {
        self.journal.lock().unwrap().global_kill_switch_state()
    }

    /// Register an active in-flight target so an emergency stop preempts it.
    pub fn register_in_flight(
        &self,
        operation_id: Digest32,
        target: PreemptionTarget,
        phase: PreemptionPhase,
    ) {
        self.in_flight
            .lock()
            .unwrap()
            .insert(operation_id, (target, phase));
    }

    /// Remove a finished operation from the active in-flight registry.
    pub fn unregister_in_flight(&self, operation_id: Digest32) {
        self.in_flight.lock().unwrap().remove(&operation_id);
    }

    /// Wait until a kill-switch engagement triggers preemption.
    pub async fn notified_preempt(&self) {
        if self.is_engaged() {
            return;
        }
        self.preempt_notify.notified().await;
    }

    /// Engage the kill switch as an OS-peer-authenticated operator and preempt
    /// all currently in-flight executions.
    pub fn engage_as(
        &self,
        operator: &AuthenticatedOperator,
        reason: &str,
        driver: &dyn PreemptionDriver,
    ) -> Result<(GlobalKillSwitchState, Vec<(Digest32, Preemption)>), String> {
        let now_ns = unix_now_ns();
        let state = self
            .journal
            .lock()
            .unwrap()
            .engage_global_kill_switch_as(operator, reason, now_ns)?;
        self.engaged.store(true, Ordering::SeqCst);
        self.preempt_notify.notify_waiters();

        let targets: Vec<(Digest32, PreemptionTarget, PreemptionPhase)> = self
            .in_flight
            .lock()
            .unwrap()
            .iter()
            .map(|(op, (t, p))| (*op, t.clone(), *p))
            .collect();

        let mut outcomes = Vec::with_capacity(targets.len());
        for (op, target, phase) in targets {
            let outcome = preempt_target(&target, phase, driver);
            outcomes.push((op, outcome));
        }
        Ok((state, outcomes))
    }

    /// Disengage the kill switch as an OS-peer-authenticated operator.
    pub fn disengage_as(
        &self,
        operator: &AuthenticatedOperator,
        reason: &str,
    ) -> Result<GlobalKillSwitchState, String> {
        let now_ns = unix_now_ns();
        let state = self
            .journal
            .lock()
            .unwrap()
            .disengage_global_kill_switch_as(operator, reason, now_ns)?;
        self.engaged.store(false, Ordering::SeqCst);
        Ok(state)
    }
}

fn unix_now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

/// Bind and serve the restricted Unix domain socket for kill-switch commands.
/// Authenticates every peer exclusively via Linux `SO_PEERCRED` (`peer_cred()`).
pub async fn serve_unix_socket(
    socket_path: &Path,
    allowed_operator_uids: Vec<u32>,
    controller: Arc<KillSwitchController>,
    driver: Arc<dyn PreemptionDriver>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let listener = bind_unix_socket(socket_path)?;
    let handle = tokio::spawn(async move {
        let mut peer_tasks = tokio::task::JoinSet::new();
        loop {
            if *shutdown.borrow() {
                break;
            }
            while peer_tasks.try_join_next().is_some() {}
            tokio::select! {
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, _addr)) = accepted else {
                        break;
                    };
                    let allowed = allowed_operator_uids.clone();
                    let ctrl = controller.clone();
                    let drv = driver.clone();
                    peer_tasks.spawn(async move {
                        let _ = handle_peer(stream, &allowed, &ctrl, &*drv).await;
                    });
                }
            }
        }
        drop(listener);
        while peer_tasks.join_next().await.is_some() {}
    });
    Ok(handle)
}

/// Bind and serve the restricted Unix domain socket under an [`arkhe_supervisor::ShutdownToken`],
/// stopping accepts on shutdown and draining active peer connections before returning.
pub async fn serve_unix_socket_with_shutdown(
    socket_path: &Path,
    allowed_operator_uids: Vec<u32>,
    controller: Arc<KillSwitchController>,
    driver: Arc<dyn PreemptionDriver>,
    shutdown: arkhe_supervisor::ShutdownToken,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let listener = bind_unix_socket(socket_path)?;
    let handle = tokio::spawn(async move {
        run_unix_socket_loop(
            listener,
            allowed_operator_uids,
            controller,
            driver,
            shutdown,
        )
        .await;
    });
    Ok(handle)
}

async fn run_unix_socket_loop(
    listener: UnixListener,
    allowed_operator_uids: Vec<u32>,
    controller: Arc<KillSwitchController>,
    driver: Arc<dyn PreemptionDriver>,
    shutdown: arkhe_supervisor::ShutdownToken,
) {
    let mut peer_tasks = tokio::task::JoinSet::new();
    loop {
        if shutdown.is_cancelled() {
            break;
        }
        while peer_tasks.try_join_next().is_some() {}
        tokio::select! {
            _ = shutdown.cancelled() => {
                break;
            }
            accepted = listener.accept() => {
                let Ok((stream, _addr)) = accepted else {
                    break;
                };
                let allowed = allowed_operator_uids.clone();
                let ctrl = controller.clone();
                let drv = driver.clone();
                peer_tasks.spawn(async move {
                    let _ = handle_peer(stream, &allowed, &ctrl, &*drv).await;
                });
            }
        }
    }
    drop(listener);
    while peer_tasks.join_next().await.is_some() {}
}

fn bind_unix_socket(socket_path: &Path) -> Result<UnixListener, String> {
    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    let listener = UnixListener::bind(socket_path).map_err(|e| {
        format!(
            "failed to bind kill-switch socket {}: {e}",
            socket_path.display()
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to restrict kill-switch socket permissions: {e}"))?;
    }

    Ok(listener)
}

async fn handle_peer(
    mut stream: UnixStream,
    allowed_operator_uids: &[u32],
    controller: &KillSwitchController,
    driver: &dyn PreemptionDriver,
) -> Result<(), String> {
    let cred = stream
        .peer_cred()
        .map_err(|e| format!("failed to read SO_PEERCRED: {e}"))?;
    let uid = cred.uid();
    let pid = cred.pid();

    let (reader_half, mut writer_half) = stream.split();
    let mut reader = BufReader::new(reader_half);
    let mut line = String::new();
    let read_bytes = reader
        .read_line(&mut line)
        .await
        .map_err(|e| e.to_string())?;
    if read_bytes == 0 {
        return Ok(());
    }

    if !allowed_operator_uids.contains(&uid) {
        let resp = KillSwitchResponse {
            ok: false,
            engaged: controller.is_engaged(),
            operator: None,
            epoch: None,
            preempted_operations: Vec::new(),
            error: Some(format!("unauthorized_os_peer_uid:{uid}")),
        };
        let mut out = serde_json::to_vec(&resp).map_err(|e| e.to_string())?;
        out.push(b'\n');
        writer_half
            .write_all(&out)
            .await
            .map_err(|e| e.to_string())?;
        return Ok(());
    }

    let operator = AuthenticatedOperator::from_os_peer(uid, pid);
    let response = match serde_json::from_str::<KillSwitchCommand>(line.trim()) {
        Ok(KillSwitchCommand::Engage { reason }) => {
            match controller.engage_as(&operator, &reason, driver) {
                Ok((state, preempted)) => KillSwitchResponse {
                    ok: true,
                    engaged: state.engaged,
                    operator: Some(state.updated_by),
                    epoch: Some(state.epoch),
                    preempted_operations: preempted
                        .into_iter()
                        .map(|(op, _)| op.to_hex())
                        .collect(),
                    error: None,
                },
                Err(e) => KillSwitchResponse {
                    ok: false,
                    engaged: controller.is_engaged(),
                    operator: Some(operator.as_str().to_owned()),
                    epoch: None,
                    preempted_operations: Vec::new(),
                    error: Some(e),
                },
            }
        }
        Ok(KillSwitchCommand::Disengage { reason }) => {
            match controller.disengage_as(&operator, &reason) {
                Ok(state) => KillSwitchResponse {
                    ok: true,
                    engaged: state.engaged,
                    operator: Some(state.updated_by),
                    epoch: Some(state.epoch),
                    preempted_operations: Vec::new(),
                    error: None,
                },
                Err(e) => KillSwitchResponse {
                    ok: false,
                    engaged: controller.is_engaged(),
                    operator: Some(operator.as_str().to_owned()),
                    epoch: None,
                    preempted_operations: Vec::new(),
                    error: Some(e),
                },
            }
        }
        Ok(KillSwitchCommand::Status) | Ok(KillSwitchCommand::Health) => match controller.state() {
            Ok(state) => KillSwitchResponse {
                ok: true,
                engaged: state.engaged,
                operator: Some(state.updated_by),
                epoch: Some(state.epoch),
                preempted_operations: Vec::new(),
                error: None,
            },
            Err(e) => KillSwitchResponse {
                ok: false,
                engaged: true,
                operator: None,
                epoch: None,
                preempted_operations: Vec::new(),
                error: Some(e),
            },
        },
        Err(e) => KillSwitchResponse {
            ok: false,
            engaged: controller.is_engaged(),
            operator: Some(operator.as_str().to_owned()),
            epoch: None,
            preempted_operations: Vec::new(),
            error: Some(format!("invalid kill-switch command: {e}")),
        },
    };

    let mut out = serde_json::to_vec(&response).map_err(|e| e.to_string())?;
    out.push(b'\n');
    writer_half
        .write_all(&out)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Client helper to send a command over the restricted Unix domain socket.
pub async fn send_unix_command(
    socket_path: &Path,
    command: &KillSwitchCommand,
) -> Result<KillSwitchResponse, String> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|e| format!("failed to connect to kill-switch socket: {e}"))?;
    let mut payload = serde_json::to_vec(command).map_err(|e| e.to_string())?;
    payload.push(b'\n');
    stream
        .write_all(&payload)
        .await
        .map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::from_str(line.trim()).map_err(|e| format!("invalid response: {e}"))
}
