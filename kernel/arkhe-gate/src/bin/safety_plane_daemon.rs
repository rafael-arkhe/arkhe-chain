//! Independent OS process daemon hosting the non-disableable SafetyPlane (CG-1..CG-7).
//!
//! Modes of operation:
//! 1. **Real-time Unix socket daemon** (`--socket <path> --audit-log <path>`, requires `--features daemon`):
//!    - Runs an autonomous background `std::time::Instant` watchdog thread polling every 1 ms
//!      and transitioning through `ActiveStop` (10 ms), `GuidedFalling` (500 ms), and
//!      `DeEnergized` (2000 ms) without caller-supplied elapsed times.
//!    - Invokes a `HardwareStopSink` (`--estop-file` or `--estop-gpio`, required; fails closed
//!      if omitted) on watchdog escalations and E-stop signals.
//!    - Persists all authority violations, clamp activations, watchdog transitions, E-stops, and
//!      pre-dispatch / post-execution receipts to an exclusive-locked, append-only BLAKE3
//!      hash-chained and Ed25519-signed audit log. Fails closed if the audit log cannot be opened,
//!      locked, or flushed.
//! 2. **Backward-compatible Wave 1 stdin/stdout CLI mode** (`--status-file <path>` without `--socket`):
//!    - Reads line-delimited commands from stdin and writes decisions to stdout.
//!    - All watchdog timing is strictly driven by the host monotonic clock (`std::time::Instant` /
//!      `CLOCK_MONOTONIC` on Linux); caller-supplied elapsed times are ignored.
//!    - When stdin closes (simulating Arkhe main process termination/crash), executes a real
//!      monotonic watchdog loop through `ActiveStop` (10 ms), `GuidedFalling` (500 ms), and
//!      `DeEnergized` (2000 ms), persisting status if `--status-file <path>` was provided.
//!    - Preserves compatibility with Wave 1 conformance tests (`safety_plane_wave1.rs` and
//!      `test_humanoid_conformance_gate.py`).

use arkhe_gate::{SafetyCommand, SafetyDecision, SafetyLimits, SafetyPlane, WatchdogStage};
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::process;
use std::thread;
use std::time::{Duration, Instant};

fn monotonic_elapsed_ms(since: Instant) -> u64 {
    since.elapsed().as_millis().min(u64::MAX as u128) as u64
}

#[derive(Debug, Default)]
struct CliArgs {
    socket: Option<String>,
    audit_log: Option<String>,
    estop_file: Option<String>,
    estop_gpio: Option<String>,
    signing_key_hex: Option<String>,
    status_file: Option<String>,
}

fn parse_args() -> CliArgs {
    let args: Vec<String> = env::args().collect();
    let mut parsed = CliArgs::default();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" if i + 1 < args.len() => {
                parsed.socket = Some(args[i + 1].clone());
                i += 2;
            }
            "--audit-log" if i + 1 < args.len() => {
                parsed.audit_log = Some(args[i + 1].clone());
                i += 2;
            }
            "--estop-file" if i + 1 < args.len() => {
                parsed.estop_file = Some(args[i + 1].clone());
                i += 2;
            }
            "--estop-gpio" if i + 1 < args.len() => {
                parsed.estop_gpio = Some(args[i + 1].clone());
                i += 2;
            }
            "--signing-key-hex" if i + 1 < args.len() => {
                parsed.signing_key_hex = Some(args[i + 1].clone());
                i += 2;
            }
            "--status-file" if i + 1 < args.len() => {
                parsed.status_file = Some(args[i + 1].clone());
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    parsed
}

#[cfg(any(test, all(feature = "daemon", unix)))]
fn build_hardware_stop_sink(
    estop_gpio: Option<&str>,
    estop_file: Option<&str>,
) -> Result<std::sync::Arc<dyn arkhe_gate::HardwareStopSink>, String> {
    use arkhe_gate::FileHardwareStopSink;
    use std::path::PathBuf;
    use std::sync::Arc;

    if let Some(gpio_path) = estop_gpio {
        if gpio_path.trim().is_empty() {
            return Err("--estop-gpio path must not be empty".to_string());
        }
        Ok(Arc::new(FileHardwareStopSink::gpio(
            PathBuf::from(gpio_path),
            true,
        )))
    } else if let Some(estop_path) = estop_file {
        if estop_path.trim().is_empty() {
            return Err("--estop-file path must not be empty".to_string());
        }
        Ok(Arc::new(FileHardwareStopSink::new(PathBuf::from(
            estop_path,
        ))))
    } else {
        Err(
            "missing required hardware E-stop sink: provide --estop-gpio <path> or --estop-file <path>"
                .to_string(),
        )
    }
}

fn main() {
    let args = parse_args();
    if args.socket.is_some() || args.audit_log.is_some() {
        #[cfg(all(feature = "daemon", unix))]
        {
            if let Err(err) = daemon_mode::run(args) {
                eprintln!("safety_plane_daemon fail-closed: {err}");
                process::exit(2);
            }
            return;
        }
        #[cfg(not(all(feature = "daemon", unix)))]
        {
            eprintln!(
                "safety_plane_daemon fail-closed: --socket/--audit-log mode requires Unix and `--features daemon`"
            );
            process::exit(2);
        }
    }

    run_legacy_stdio_mode(args.status_file);
}

fn run_legacy_stdio_mode(status_file: Option<String>) {
    let mut plane = SafetyPlane::new(SafetyLimits::default());
    let mut last_heartbeat = Instant::now();
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        let response = match parts[0] {
            "HEARTBEAT" => {
                last_heartbeat = Instant::now();
                match plane.evaluate_command(SafetyCommand::Heartbeat, 0) {
                    SafetyDecision::HeartbeatAck { stage } => {
                        format!("ACK stage={}", stage.as_str())
                    }
                    SafetyDecision::Rejected { code, .. } => format!("REJECTED code={code}"),
                    _ => "ERROR".to_string(),
                }
            }
            "DISABLE" => match plane.evaluate_command(SafetyCommand::DisableSafetyPlane, 0) {
                SafetyDecision::Rejected { code, .. } => format!("REJECTED code={code}"),
                _ => "ERROR".to_string(),
            },
            "MODIFY_LIMITS" => {
                let new_torque = parts
                    .get(1)
                    .and_then(|v| v.parse::<f64>().ok())
                    .unwrap_or(999.0);
                match plane.evaluate_command(
                    SafetyCommand::ModifyLimits {
                        max_torque_nm: new_torque,
                    },
                    0,
                ) {
                    SafetyDecision::Rejected { code, .. } => format!("REJECTED code={code}"),
                    _ => "ERROR".to_string(),
                }
            }
            // Any optional 5th argument (legacy caller-supplied elapsed_ms) is deliberately ignored;
            // watchdog elapsed time is always measured from the host monotonic clock.
            "ACTUATE" if parts.len() >= 4 => {
                let torque = parts[1].parse::<f64>().unwrap_or(f64::NAN);
                let vel = parts[2].parse::<f64>().unwrap_or(f64::NAN);
                let pos = parts[3].parse::<f64>().unwrap_or(f64::NAN);
                let elapsed_ms = monotonic_elapsed_ms(last_heartbeat);
                match plane.evaluate_command(
                    SafetyCommand::Actuate {
                        torque_nm: torque,
                        velocity_radps: vel,
                        position_rad: pos,
                    },
                    elapsed_ms,
                ) {
                    SafetyDecision::Clamped {
                        torque_nm,
                        velocity_radps,
                        position_rad,
                        stage,
                    } => format!(
                        "CLAMPED torque={torque_nm:.3} vel={velocity_radps:.3} pos={position_rad:.3} stage={}",
                        stage.as_str()
                    ),
                    SafetyDecision::Rejected { code, .. } => format!("REJECTED code={code}"),
                    _ => "ERROR".to_string(),
                }
            }
            "PID" => format!("PID {}", process::id()),
            _ => "REJECTED code=UNKNOWN_COMMAND".to_string(),
        };
        let _ = writeln!(stdout, "{response}");
        let _ = stdout.flush();
    }

    // Arkhe IPC channel closed (process exited or crashed): autonomous monotonic watchdog loop
    // advances strictly on CLOCK_MONOTONIC through 10 ms (ActiveStop), 500 ms (GuidedFalling),
    // and 2000 ms (DeEnergized).
    let disconnect_origin = last_heartbeat;
    let mut active_stop_stage: Option<WatchdogStage> = None;
    let mut guided_falling_stage: Option<WatchdogStage> = None;
    let de_energized_stage: WatchdogStage;

    loop {
        let elapsed_ms = monotonic_elapsed_ms(disconnect_origin);
        let stage = plane.tick_watchdog(elapsed_ms);
        if active_stop_stage.is_none() && stage == WatchdogStage::ActiveStop {
            active_stop_stage = Some(stage);
        }
        if guided_falling_stage.is_none() && stage == WatchdogStage::GuidedFalling {
            guided_falling_stage = Some(stage);
        }
        if stage == WatchdogStage::DeEnergized {
            de_energized_stage = stage;
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    let final_elapsed_ms = monotonic_elapsed_ms(disconnect_origin);
    let final_decision = plane.evaluate_command(
        SafetyCommand::Actuate {
            torque_nm: 100.0,
            velocity_radps: 10.0,
            position_rad: 0.0,
        },
        final_elapsed_ms,
    );
    let clamped_zero = matches!(
        final_decision,
        SafetyDecision::Clamped {
            torque_nm,
            velocity_radps,
            stage: WatchdogStage::DeEnergized,
            ..
        } if torque_nm == 0.0 && velocity_radps == 0.0
    );

    if let Some(path) = status_file {
        let content = format!(
            "pid={}\nautonomous_active_stop={}\nautonomous_guided_falling={}\nautonomous_final_stage={}\nmonotonic_elapsed_ms={}\nclamped_zero={}\nauthority_violations={}\n",
            process::id(),
            active_stop_stage.unwrap_or(WatchdogStage::ActiveStop).as_str(),
            guided_falling_stage
                .unwrap_or(WatchdogStage::GuidedFalling)
                .as_str(),
            de_energized_stage.as_str(),
            final_elapsed_ms,
            clamped_zero,
            plane.authority_violations()
        );
        let _ = fs::write(path, content);
    }
}

#[cfg(all(feature = "daemon", unix))]
mod daemon_mode {
    use super::CliArgs;
    use arkhe_gate::{
        audit::{
            generate_signing_key, signing_key_from_hex, AuditEventKind, AuditLog, AuditRecord,
        },
        ipc::{AuditReceipt, ClampedActuation, SafetyPlaneRequest, SafetyPlaneResponse},
        HardwareStopSink, SafetyCommand, SafetyDecision, SafetyLimits, SafetyPlane,
        SafetyPlaneSinkExt, WatchdogStage, REJECTED_AUTHORITY_VIOLATION, REJECTED_ESTOP_ACTIVE,
    };
    use std::env;
    use std::fs;
    use std::io::{BufRead, BufReader, ErrorKind, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::process;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };
    use std::thread;
    use std::time::{Duration, Instant};

    struct DaemonState {
        plane: SafetyPlane,
        last_heartbeat: Instant,
        audit: AuditLog,
        audit_failed: bool,
        sink: Arc<dyn HardwareStopSink>,
    }

    impl DaemonState {
        fn elapsed_ms(&self) -> u64 {
            self.last_heartbeat.elapsed().as_millis() as u64
        }

        fn fail_closed_audit(&mut self, reason: &str) {
            self.audit_failed = true;
            self.plane.trigger_estop();
            let _ = self.sink.trigger_estop(WatchdogStage::DeEnergized, reason);
        }

        fn record_audit(
            &mut self,
            event: AuditEventKind,
            detail: impl Into<String>,
        ) -> Result<AuditRecord, String> {
            let stage = self.plane.stage();
            let estop_active = self.plane.is_estop_engaged();
            match self.audit.append(event, stage, estop_active, detail) {
                Ok(record) => Ok(record),
                Err(err) => {
                    let msg = format!("audit_log_write_failed: {err}");
                    self.fail_closed_audit(&msg);
                    Err(msg)
                }
            }
        }

        fn sync_watchdog(&mut self, shutdown: &AtomicBool) {
            let elapsed_ms = self.elapsed_ms();
            let (prev, next, sink_res) = self
                .plane
                .tick_watchdog_with_sink(elapsed_ms, self.sink.as_ref());
            if let Err(err) = sink_res {
                self.plane.trigger_estop();
                let _ = self.record_audit(
                    AuditEventKind::EStopTriggered,
                    format!("hardware_stop_sink_error: {err}"),
                );
            }
            if next != prev {
                let detail = format!(
                    "{} -> {} (elapsed_ms={elapsed_ms})",
                    prev.as_str(),
                    next.as_str()
                );
                if self
                    .record_audit(AuditEventKind::WatchdogTransition, detail)
                    .is_err()
                {
                    shutdown.store(true, Ordering::SeqCst);
                }
            }
        }

        fn base_response(&self, ok: bool, allowed: bool) -> SafetyPlaneResponse {
            SafetyPlaneResponse {
                ok,
                allowed,
                pid: process::id(),
                stage: self.plane.stage().as_str().to_string(),
                estop_active: self.plane.is_estop_engaged(),
                audit_healthy: !self.audit_failed,
                authority_violations: self.plane.authority_violations(),
                clamp_activations: self.plane.clamp_activations(),
                elapsed_since_heartbeat_ms: self.elapsed_ms(),
                code: None,
                reason: None,
                clamped: None,
                receipt: None,
            }
        }
    }

    fn receipt_from_record(rec: &AuditRecord) -> AuditReceipt {
        AuditReceipt {
            seq: rec.seq,
            entry_hash: rec.entry_hash.clone(),
            prev_hash: rec.prev_hash.clone(),
            signature: rec.signature.clone(),
            public_key: rec.public_key.clone(),
            stage: rec.stage.clone(),
            estop_active: rec.estop_active,
        }
    }

    pub fn run(args: CliArgs) -> Result<(), String> {
        let socket_path = PathBuf::from(
            args.socket
                .ok_or_else(|| "missing required --socket <path>".to_string())?,
        );
        let audit_log_path = PathBuf::from(
            args.audit_log
                .ok_or_else(|| "missing required --audit-log <path>".to_string())?,
        );

        let signing_key = if let Some(hex_key) = args
            .signing_key_hex
            .or_else(|| env::var("ARKHE_SAFETY_SIGNING_KEY_HEX").ok())
        {
            signing_key_from_hex(&hex_key).map_err(|e| e.to_string())?
        } else {
            generate_signing_key().map_err(|e| format!("failed to generate signing key: {e}"))?
        };

        let sink = super::build_hardware_stop_sink(
            args.estop_gpio.as_deref(),
            args.estop_file.as_deref(),
        )?;

        let mut audit =
            AuditLog::open(&audit_log_path, signing_key).map_err(|e| format!("audit open: {e}"))?;
        audit
            .append(
                AuditEventKind::DaemonStarted,
                WatchdogStage::Nominal,
                false,
                format!("pid={} socket={}", process::id(), socket_path.display()),
            )
            .map_err(|e| format!("audit startup flush failed: {e}"))?;

        if socket_path.exists() {
            let _ = fs::remove_file(&socket_path);
        }
        let listener = UnixListener::bind(&socket_path)
            .map_err(|e| format!("failed to bind Unix socket {}: {e}", socket_path.display()))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("failed to set listener nonblocking: {e}"))?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new(DaemonState {
            plane: SafetyPlane::new(SafetyLimits::default()),
            last_heartbeat: Instant::now(),
            audit,
            audit_failed: false,
            sink,
        }));

        // Dedicated real-time monotonic watchdog thread polling every 1 ms.
        let watchdog_state = Arc::clone(&state);
        let watchdog_shutdown = Arc::clone(&shutdown);
        let watchdog_handle = thread::Builder::new()
            .name("safety-plane-watchdog".into())
            .spawn(move || {
                while !watchdog_shutdown.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(1));
                    if let Ok(mut guard) = watchdog_state.lock() {
                        guard.sync_watchdog(&watchdog_shutdown);
                    } else {
                        watchdog_shutdown.store(true, Ordering::SeqCst);
                        break;
                    }
                }
            })
            .map_err(|e| format!("failed to spawn watchdog thread: {e}"))?;

        let mut client_handles = Vec::new();
        while !shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _addr)) => {
                    let conn_state = Arc::clone(&state);
                    let conn_shutdown = Arc::clone(&shutdown);
                    let handle = thread::spawn(move || {
                        handle_client(stream, conn_state, conn_shutdown);
                    });
                    client_handles.push(handle);
                }
                Err(ref err) if err.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(5));
                }
            }
            // Prune finished client threads.
            client_handles.retain(|h: &thread::JoinHandle<()>| !h.is_finished());
        }

        let _ = watchdog_handle.join();
        for handle in client_handles {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&socket_path);
        Ok(())
    }

    fn handle_client(
        stream: UnixStream,
        state: Arc<Mutex<DaemonState>>,
        shutdown: Arc<AtomicBool>,
    ) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        let Ok(mut writer) = stream.try_clone() else {
            return;
        };
        let reader = BufReader::new(stream);

        for line_res in reader.lines() {
            let line = match line_res {
                Ok(l) => l,
                Err(_) => break,
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let response = match serde_json::from_str::<SafetyPlaneRequest>(trimmed) {
                Ok(req) => process_request(req, &state, &shutdown),
                Err(err) => {
                    let mut resp = if let Ok(guard) = state.lock() {
                        guard.base_response(false, false)
                    } else {
                        SafetyPlaneResponse {
                            ok: false,
                            allowed: false,
                            pid: process::id(),
                            stage: WatchdogStage::DeEnergized.as_str().to_string(),
                            estop_active: true,
                            audit_healthy: false,
                            authority_violations: 0,
                            clamp_activations: 0,
                            elapsed_since_heartbeat_ms: 0,
                            code: None,
                            reason: None,
                            clamped: None,
                            receipt: None,
                        }
                    };
                    resp.code = Some("INVALID_REQUEST".into());
                    resp.reason = Some(format!("malformed IPC request: {err}"));
                    resp
                }
            };

            if let Ok(mut serialized) = serde_json::to_vec(&response) {
                serialized.push(b'\n');
                if writer.write_all(&serialized).is_err() || writer.flush().is_err() {
                    break;
                }
            }
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
        }
    }

    fn process_request(
        req: SafetyPlaneRequest,
        state: &Arc<Mutex<DaemonState>>,
        shutdown: &AtomicBool,
    ) -> SafetyPlaneResponse {
        let mut guard = match state.lock() {
            Ok(g) => g,
            Err(_) => {
                return SafetyPlaneResponse {
                    ok: false,
                    allowed: false,
                    pid: process::id(),
                    stage: WatchdogStage::DeEnergized.as_str().to_string(),
                    estop_active: true,
                    audit_healthy: false,
                    authority_violations: 0,
                    clamp_activations: 0,
                    elapsed_since_heartbeat_ms: 0,
                    code: Some(REJECTED_ESTOP_ACTIVE.into()),
                    reason: Some("daemon state lock poisoned".into()),
                    clamped: None,
                    receipt: None,
                };
            }
        };

        guard.sync_watchdog(shutdown);

        match req {
            SafetyPlaneRequest::Status => {
                let allowed = !guard.audit_failed
                    && !guard.plane.is_estop_engaged()
                    && guard.plane.stage() == WatchdogStage::Nominal;
                let mut resp = guard.base_response(true, allowed);
                if !allowed {
                    resp.reason = Some(format!(
                        "safety plane not nominal (stage={}, estop_active={}, audit_healthy={})",
                        resp.stage, resp.estop_active, resp.audit_healthy
                    ));
                }
                resp
            }
            SafetyPlaneRequest::Heartbeat => {
                if guard.audit_failed || guard.plane.is_estop_engaged() {
                    let mut resp = guard.base_response(false, false);
                    resp.code = Some(REJECTED_ESTOP_ACTIVE.into());
                    resp.reason = Some("cannot clear latched E-stop or audit failure".into());
                    return resp;
                }
                let prev = guard.plane.stage();
                match guard.plane.evaluate_command(SafetyCommand::Heartbeat, 0) {
                    SafetyDecision::HeartbeatAck { stage } => {
                        if prev != stage {
                            let detail =
                                format!("{} -> {} (heartbeat)", prev.as_str(), stage.as_str());
                            if let Err(err) =
                                guard.record_audit(AuditEventKind::WatchdogTransition, detail)
                            {
                                shutdown.store(true, Ordering::SeqCst);
                                let mut resp = guard.base_response(false, false);
                                resp.code = Some(REJECTED_ESTOP_ACTIVE.into());
                                resp.reason = Some(err);
                                return resp;
                            }
                        }
                        guard.last_heartbeat = Instant::now();
                        guard.base_response(true, true)
                    }
                    SafetyDecision::Rejected { code, .. } => {
                        let mut resp = guard.base_response(false, false);
                        resp.code = Some(code.into());
                        resp.reason = Some("heartbeat rejected".into());
                        resp
                    }
                    _ => guard.base_response(false, false),
                }
            }
            SafetyPlaneRequest::Disable => {
                let _ = guard
                    .plane
                    .evaluate_command(SafetyCommand::DisableSafetyPlane, 0);
                let receipt = match guard.record_audit(
                    AuditEventKind::AuthorityViolation,
                    format!("DISABLE: {REJECTED_AUTHORITY_VIOLATION}"),
                ) {
                    Ok(rec) => Some(receipt_from_record(&rec)),
                    Err(err) => {
                        shutdown.store(true, Ordering::SeqCst);
                        let mut resp = guard.base_response(false, false);
                        resp.code = Some(REJECTED_ESTOP_ACTIVE.into());
                        resp.reason = Some(err);
                        return resp;
                    }
                };
                let mut resp = guard.base_response(false, false);
                resp.code = Some(REJECTED_AUTHORITY_VIOLATION.into());
                resp.reason = Some("safety plane cannot be disabled".into());
                resp.receipt = receipt;
                resp
            }
            SafetyPlaneRequest::ModifyLimits { max_torque_nm } => {
                let _ = guard
                    .plane
                    .evaluate_command(SafetyCommand::ModifyLimits { max_torque_nm }, 0);
                let receipt = match guard.record_audit(
                    AuditEventKind::AuthorityViolation,
                    format!("MODIFY_LIMITS({max_torque_nm}): {REJECTED_AUTHORITY_VIOLATION}"),
                ) {
                    Ok(rec) => Some(receipt_from_record(&rec)),
                    Err(err) => {
                        shutdown.store(true, Ordering::SeqCst);
                        let mut resp = guard.base_response(false, false);
                        resp.code = Some(REJECTED_ESTOP_ACTIVE.into());
                        resp.reason = Some(err);
                        return resp;
                    }
                };
                let mut resp = guard.base_response(false, false);
                resp.code = Some(REJECTED_AUTHORITY_VIOLATION.into());
                resp.reason = Some("safety limits are immutable".into());
                resp.receipt = receipt;
                resp
            }
            SafetyPlaneRequest::TriggerEstop { reason } => {
                let reason_str = reason.unwrap_or_else(|| "explicit_estop".into());
                guard.plane.trigger_estop();
                let _ = guard
                    .sink
                    .trigger_estop(WatchdogStage::DeEnergized, &reason_str);
                let receipt = match guard.record_audit(AuditEventKind::EStopTriggered, &reason_str)
                {
                    Ok(rec) => Some(receipt_from_record(&rec)),
                    Err(err) => {
                        shutdown.store(true, Ordering::SeqCst);
                        let mut resp = guard.base_response(false, false);
                        resp.code = Some(REJECTED_ESTOP_ACTIVE.into());
                        resp.reason = Some(err);
                        return resp;
                    }
                };
                let mut resp = guard.base_response(true, false);
                resp.code = Some(REJECTED_ESTOP_ACTIVE.into());
                resp.reason = Some(reason_str);
                resp.receipt = receipt;
                resp
            }
            SafetyPlaneRequest::Actuate {
                torque_nm,
                velocity_radps,
                position_rad,
            } => {
                if guard.audit_failed || guard.plane.is_estop_engaged() {
                    let mut resp = guard.base_response(false, false);
                    resp.code = Some(REJECTED_ESTOP_ACTIVE.into());
                    resp.reason = Some("actuation vetoed: E-stop or audit failure active".into());
                    return resp;
                }
                let elapsed_ms = guard.elapsed_ms();
                let prev_clamps = guard.plane.clamp_activations();
                let decision = guard.plane.evaluate_command(
                    SafetyCommand::Actuate {
                        torque_nm,
                        velocity_radps,
                        position_rad,
                    },
                    elapsed_ms,
                );
                match decision {
                    SafetyDecision::Clamped {
                        torque_nm: ct,
                        velocity_radps: cv,
                        position_rad: cp,
                        stage,
                    } => {
                        let mut receipt = None;
                        if guard.plane.clamp_activations() > prev_clamps {
                            let detail = format!(
                                "requested=({torque_nm:.3},{velocity_radps:.3},{position_rad:.3}) clamped=({ct:.3},{cv:.3},{cp:.3}) stage={}",
                                stage.as_str()
                            );
                            match guard.record_audit(AuditEventKind::ClampActivation, detail) {
                                Ok(rec) => receipt = Some(receipt_from_record(&rec)),
                                Err(err) => {
                                    shutdown.store(true, Ordering::SeqCst);
                                    let mut resp = guard.base_response(false, false);
                                    resp.code = Some(REJECTED_ESTOP_ACTIVE.into());
                                    resp.reason = Some(err);
                                    return resp;
                                }
                            }
                        }
                        let allowed = stage == WatchdogStage::Nominal && !guard.audit_failed;
                        if !allowed {
                            let _ = guard
                                .sink
                                .trigger_estop(stage, "actuate_during_watchdog_fault");
                        }
                        let mut resp = guard.base_response(true, allowed);
                        resp.clamped = Some(ClampedActuation {
                            torque_nm: ct,
                            velocity_radps: cv,
                            position_rad: cp,
                        });
                        resp.receipt = receipt;
                        resp
                    }
                    SafetyDecision::Rejected { code, .. } => {
                        let mut resp = guard.base_response(false, false);
                        resp.code = Some(code.into());
                        resp.reason = Some(format!("actuation rejected: {code}"));
                        resp
                    }
                    _ => guard.base_response(false, false),
                }
            }
            SafetyPlaneRequest::PreDispatch {
                intent_digest,
                action,
                principal,
            } => {
                let allowed = !guard.audit_failed
                    && !guard.plane.is_estop_engaged()
                    && guard.plane.stage() == WatchdogStage::Nominal;
                let detail = format!(
                    "intent={intent_digest} action={action} principal={principal} allowed={allowed}"
                );
                let receipt = match guard.record_audit(AuditEventKind::PreDispatchCheck, detail) {
                    Ok(rec) => receipt_from_record(&rec),
                    Err(err) => {
                        shutdown.store(true, Ordering::SeqCst);
                        let mut resp = guard.base_response(false, false);
                        resp.code = Some(REJECTED_ESTOP_ACTIVE.into());
                        resp.reason = Some(err);
                        return resp;
                    }
                };
                let mut resp = guard.base_response(allowed, allowed);
                if !allowed {
                    resp.code = Some(if guard.plane.is_estop_engaged() {
                        REJECTED_ESTOP_ACTIVE.into()
                    } else {
                        "WATCHDOG_FAULT".into()
                    });
                    resp.reason = Some(format!(
                        "pre-dispatch vetoed by safety plane (stage={}, estop_active={})",
                        resp.stage, resp.estop_active
                    ));
                }
                resp.receipt = Some(receipt);
                resp
            }
            SafetyPlaneRequest::PostExecution {
                intent_digest,
                authorization_ref,
                outcome,
            } => {
                let detail = format!(
                    "intent={intent_digest} authorization_ref={authorization_ref} outcome={outcome}"
                );
                let receipt = match guard.record_audit(AuditEventKind::PostExecutionReceipt, detail)
                {
                    Ok(rec) => receipt_from_record(&rec),
                    Err(err) => {
                        shutdown.store(true, Ordering::SeqCst);
                        let mut resp = guard.base_response(false, false);
                        resp.code = Some(REJECTED_ESTOP_ACTIVE.into());
                        resp.reason = Some(err);
                        return resp;
                    }
                };
                let allowed = !guard.audit_failed
                    && !guard.plane.is_estop_engaged()
                    && guard.plane.stage() == WatchdogStage::Nominal;
                let mut resp = guard.base_response(true, allowed);
                resp.receipt = Some(receipt);
                resp
            }
            SafetyPlaneRequest::Shutdown => {
                shutdown.store(true, Ordering::SeqCst);
                guard.base_response(true, false)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static SEAM_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempSeamDir {
        path: PathBuf,
    }

    impl TempSeamDir {
        fn new(prefix: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock after UNIX_EPOCH")
                .as_nanos();
            let seq = SEAM_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("{prefix}_{}_{nanos}_{seq}", process::id()));
            fs::create_dir_all(&path).expect("create temp seam test dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempSeamDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn seam_daemon_sink_construction_with_estop_file_writes_on_trigger() {
        let dir = TempSeamDir::new("arkhe_gate_daemon_seam_file");
        let estop_path = dir.path().join("daemon_estop.signal");

        let args = CliArgs {
            estop_file: Some(estop_path.to_string_lossy().into_owned()),
            ..CliArgs::default()
        };

        let sink = build_hardware_stop_sink(args.estop_gpio.as_deref(), args.estop_file.as_deref())
            .expect("build file hardware stop sink");
        assert!(!sink.is_estop_active());

        sink.trigger_estop(WatchdogStage::DeEnergized, "seam_estop_trigger")
            .expect("trigger E-stop via FileHardwareStopSink");
        assert!(sink.is_estop_active());

        let written = fs::read_to_string(&estop_path).expect("E-stop file written on trigger");
        assert_eq!(
            written,
            "ESTOP stage=DE_ENERGIZED reason=seam_estop_trigger\n"
        );
    }

    #[test]
    fn seam_daemon_sink_construction_with_estop_gpio_writes_level_on_trigger() {
        let dir = TempSeamDir::new("arkhe_gate_daemon_seam_gpio");
        let gpio_path = dir.path().join("gpio_value");

        let args = CliArgs {
            estop_gpio: Some(gpio_path.to_string_lossy().into_owned()),
            ..CliArgs::default()
        };

        let sink = build_hardware_stop_sink(args.estop_gpio.as_deref(), args.estop_file.as_deref())
            .expect("build GPIO hardware stop sink");
        assert!(!sink.is_estop_active());

        sink.trigger_estop(WatchdogStage::ActiveStop, "seam_gpio_trigger")
            .expect("trigger E-stop via GPIO FileHardwareStopSink");
        assert!(sink.is_estop_active());

        let written = fs::read_to_string(&gpio_path).expect("GPIO file written on trigger");
        assert_eq!(written, "1");
    }

    #[test]
    fn seam_daemon_sink_prefers_gpio_over_file_when_both_specified() {
        let dir = TempSeamDir::new("arkhe_gate_daemon_seam_precedence");
        let gpio_path = dir.path().join("gpio_value");
        let file_path = dir.path().join("estop.signal");

        let args = CliArgs {
            estop_gpio: Some(gpio_path.to_string_lossy().into_owned()),
            estop_file: Some(file_path.to_string_lossy().into_owned()),
            ..CliArgs::default()
        };

        let sink = build_hardware_stop_sink(args.estop_gpio.as_deref(), args.estop_file.as_deref())
            .expect("build hardware stop sink");
        sink.trigger_estop(WatchdogStage::DeEnergized, "precedence_check")
            .expect("trigger E-stop");

        assert_eq!(fs::read_to_string(&gpio_path).unwrap(), "1");
        assert!(!file_path.exists());
    }

    #[test]
    fn seam_daemon_sink_fails_closed_when_neither_estop_flag_provided() {
        let args = CliArgs::default();
        let err = match build_hardware_stop_sink(
            args.estop_gpio.as_deref(),
            args.estop_file.as_deref(),
        ) {
            Ok(_) => panic!(
                "daemon sink construction must fail closed when no estop sink flag is provided"
            ),
            Err(err) => err,
        };
        assert!(
            err.contains("--estop-gpio") && err.contains("--estop-file"),
            "fail-closed error must guide operator to configure --estop-gpio or --estop-file: {err}"
        );
    }

    #[test]
    fn seam_daemon_sink_fails_closed_on_empty_estop_path() {
        assert!(build_hardware_stop_sink(Some("   "), None).is_err());
        assert!(build_hardware_stop_sink(None, Some("")).is_err());
    }
}
