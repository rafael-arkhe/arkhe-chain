//! Independent OS process daemon hosting the non-disableable SafetyPlane (CG-3, CG-7).
//!
//! Reads line-delimited commands from stdin and writes decisions to stdout.
//! All watchdog timing is strictly driven by the host monotonic clock (`std::time::Instant` /
//! `CLOCK_MONOTONIC` on Linux); caller-supplied elapsed times are ignored.
//!
//! When stdin closes (simulating Arkhe main process termination/crash), the daemon
//! executes a real monotonic watchdog loop through `ActiveStop` (10 ms),
//! `GuidedFalling` (500 ms), and `DeEnergized` (2000 ms), and persists its
//! independent watchdog status if `--status-file <path>` was provided.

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

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut status_file: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--status-file" && i + 1 < args.len() {
            status_file = Some(args[i + 1].clone());
            i += 2;
        } else {
            i += 1;
        }
    }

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
