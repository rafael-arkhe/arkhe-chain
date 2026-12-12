//! Independent OS process daemon hosting the non-disableable SafetyPlane (CG-3, CG-7).
//!
//! Reads line-delimited commands from stdin and writes decisions to stdout.
//! When stdin closes (simulating Arkhe main process termination/crash), the daemon
//! transitions autonomously through the watchdog fail-safe states and persists
//! its independent watchdog status if `--status-file <path>` was provided.

use arkhe_gate::{SafetyCommand, SafetyDecision, SafetyLimits, SafetyPlane, WatchdogStage};
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::process;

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
            "HEARTBEAT" => match plane.evaluate_command(SafetyCommand::Heartbeat, 0) {
                SafetyDecision::HeartbeatAck { stage } => {
                    format!("ACK stage={}", stage.as_str())
                }
                _ => "ERROR".to_string(),
            },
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
            "ACTUATE" if parts.len() >= 5 => {
                let torque = parts[1].parse::<f64>().unwrap_or(f64::NAN);
                let vel = parts[2].parse::<f64>().unwrap_or(f64::NAN);
                let pos = parts[3].parse::<f64>().unwrap_or(f64::NAN);
                let elapsed_ms = parts[4].parse::<u64>().unwrap_or(0);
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

    // Arkhe IPC channel closed (process exited or crashed): autonomous watchdog takes over.
    let active_stop_stage = plane.tick_watchdog(10);
    let de_energized_stage = plane.tick_watchdog(2_000);
    let final_decision = plane.evaluate_command(
        SafetyCommand::Actuate {
            torque_nm: 100.0,
            velocity_radps: 10.0,
            position_rad: 0.0,
        },
        2_000,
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
            "pid={}\nautonomous_active_stop={}\nautonomous_final_stage={}\nclamped_zero={}\nauthority_violations={}\n",
            process::id(),
            active_stop_stage.as_str(),
            de_energized_stage.as_str(),
            clamped_zero,
            plane.authority_violations()
        );
        let _ = fs::write(path, content);
    }
}
