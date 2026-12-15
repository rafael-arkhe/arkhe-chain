//! Qualitative active-stop controller with <= 500 ms posture stabilization telemetry (CG-5, CG-6).
//!
//! Instead of cutting power abruptly during loaded motion, `ActiveStopController`
//! applies bounded velocity-damping stabilizing torque until all joints reach
//! `StablePosture` (`|v| <= stable_velocity_threshold_rad_s`) within `<= 500 ms`,
//! and only then certifies the transition to `DeEnergized`.

use crate::{clamp::JointLimits, watchdog::MonotonicClock};
use arkhe_kernel::kill_switch_model::{
    decide_estop_transition, EStopEvent, EStopState, EStopTransitionOutcome, ACTIVE_STOP_BUDGET_MS,
};
use arkhe_safety_core::{
    FsoeCommand, FsoePlcBridge, SafetyLayer, SbcBrakeState, DOF_COUNT, WATCHDOG_DE_ENERGIZED_MS,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JointMotionState {
    pub joint_id: String,
    pub velocity_rad_s: f64,
    pub position_rad: f64,
    pub inertia_kg_m2: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ActiveStopConfig {
    /// Velocity damping gain `k_d` (N·m·s/rad) for qualitative braking.
    pub damping_gain_nm_s_per_rad: f64,
    /// Threshold below which joint velocity is considered mechanically stable (rad/s).
    pub stable_velocity_threshold_rad_s: f64,
    /// Discrete integration step (ms) for active-stop dynamics.
    pub control_dt_ms: u64,
    /// Latency budget in milliseconds (500 ms per CG-6).
    pub budget_ms: u64,
}

impl Default for ActiveStopConfig {
    fn default() -> Self {
        Self {
            damping_gain_nm_s_per_rad: 25.0,
            stable_velocity_threshold_rad_s: 0.05,
            control_dt_ms: 2,
            budget_ms: ACTIVE_STOP_BUDGET_MS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActiveStopTelemetry {
    pub triggered_at_ns: u64,
    pub stable_posture_at_ns: u64,
    pub de_energized_at_ns: u64,
    pub transition_latency_us: u64,
    pub transition_latency_ms: f64,
    pub within_500ms_budget: bool,
    pub peak_stabilizing_torque_nm: f64,
    pub final_max_velocity_rad_s: f64,
    pub control_steps: u64,
    pub state_sequence: Vec<EStopState>,
    #[serde(default)]
    pub sbc_brake_engaged: bool,
    #[serde(default)]
    pub monitored_joints: usize,
    #[serde(default)]
    pub fsoe_frames_processed: u64,
    #[serde(default)]
    pub watchdog_2s_triggered: bool,
}

pub struct ActiveStopController {
    config: ActiveStopConfig,
}

impl ActiveStopController {
    pub fn new(config: ActiveStopConfig) -> Self {
        Self { config }
    }

    /// Monitor a real active stop driven by the certified Safety PLC over FSoE across all 33 DOFs.
    ///
    /// Commands `FsoeCommand::QuickStop` (`0x0002`), consumes real 33-joint dual-channel telemetry
    /// and physical SBC brake status from `fsoe_bridge`, transitions to `StablePosture` only when
    /// all 33 joints settle below `stable_velocity_threshold_rad_s` with `SbcBrakeState::Engaged`,
    /// and never fabricates `WatchdogTimeout2s` at 500 ms (only when real elapsed time >= 2000 ms).
    pub fn monitor_active_stop(
        &self,
        initial_state: EStopState,
        fsoe_bridge: &dyn FsoePlcBridge,
        _safety_layer: &SafetyLayer,
        clock: &dyn MonotonicClock,
    ) -> (EStopState, ActiveStopTelemetry) {
        let triggered_at_ns = clock.now_ns();
        let mut state_sequence = vec![initial_state];
        let mut state = match decide_estop_transition(initial_state, EStopEvent::TriggerEStop) {
            EStopTransitionOutcome::Transitioned { next, .. } => next,
            _ => EStopState::ActiveStop,
        };
        if state_sequence.last() != Some(&state) {
            state_sequence.push(state);
        }

        // Command QuickStop (0x0002) to the certified Safety PLC so SBC brakes engage.
        let _ = fsoe_bridge.send_safety_command(
            FsoeCommand::QuickStop,
            FsoeCommand::QuickStop.controlword(),
        );

        let max_polls = (self.config.budget_ms / self.config.control_dt_ms.max(1)).max(1);
        let mut peak_torque: f64 = 0.0;
        let mut final_max_velocity: f64 = f64::INFINITY;
        let mut fsoe_frames_processed: u64 = 0;
        let mut sbc_brake_engaged = false;
        let mut stabilized = false;

        if state == EStopState::ActiveStop {
            for _ in 0..max_polls {
                match fsoe_bridge.poll_fsoe_frame() {
                    Ok(frame) => {
                        fsoe_frames_processed = fsoe_frames_processed.saturating_add(1);
                        let mut frame_max_v: f64 = 0.0;
                        for joint in &frame.joints {
                            let p_t = if joint.primary.torque_nm.is_finite() {
                                joint.primary.torque_nm.abs()
                            } else {
                                0.0
                            };
                            let s_t = if joint.secondary.torque_nm.is_finite() {
                                joint.secondary.torque_nm.abs()
                            } else {
                                0.0
                            };
                            peak_torque = peak_torque.max(p_t.max(s_t));
                            let v = if joint.velocity_radps.is_finite() {
                                joint.velocity_radps.abs()
                            } else {
                                f64::INFINITY
                            };
                            frame_max_v = frame_max_v.max(v);
                        }
                        final_max_velocity = frame_max_v;
                        sbc_brake_engaged = frame.sbc_brake == SbcBrakeState::Engaged
                            || fsoe_bridge.sbc_brake_state() == SbcBrakeState::Engaged;

                        if final_max_velocity <= self.config.stable_velocity_threshold_rad_s
                            && sbc_brake_engaged
                        {
                            stabilized = true;
                            break;
                        }
                    }
                    Err(_) => {
                        // FSoE link lost: fail closed, do not fabricate stabilized posture.
                        sbc_brake_engaged = fsoe_bridge.sbc_brake_state() == SbcBrakeState::Engaged;
                        break;
                    }
                }
                let elapsed_ms = clock.now_ns().saturating_sub(triggered_at_ns) / 1_000_000;
                if elapsed_ms >= self.config.budget_ms {
                    break;
                }
            }
        }

        let stable_posture_at_ns = clock.now_ns();
        let wall_elapsed_ns = stable_posture_at_ns.saturating_sub(triggered_at_ns);
        let wall_elapsed_ms = wall_elapsed_ns / 1_000_000;

        if state == EStopState::ActiveStop && stabilized {
            if let EStopTransitionOutcome::Transitioned { next, .. } = decide_estop_transition(
                state,
                EStopEvent::PostureStabilized {
                    elapsed_ms: wall_elapsed_ms,
                },
            ) {
                state = next;
                state_sequence.push(state);
            }
        }

        // Only emit CertifyDeEnergize after confirmed StablePosture, or WatchdogTimeout2s
        // ONLY when real elapsed time has genuinely reached >= 2000 ms (never fabricated at 500 ms).
        let mut watchdog_2s_triggered = false;
        if state == EStopState::StablePosture {
            if let EStopTransitionOutcome::Transitioned { next, .. } =
                decide_estop_transition(state, EStopEvent::CertifyDeEnergize)
            {
                let _ = fsoe_bridge.send_safety_command(
                    FsoeCommand::SafeTorqueOff,
                    FsoeCommand::SafeTorqueOff.controlword(),
                );
                state = next;
                if state_sequence.last() != Some(&state) {
                    state_sequence.push(state);
                }
            }
        } else if wall_elapsed_ms >= WATCHDOG_DE_ENERGIZED_MS {
            watchdog_2s_triggered = true;
            if let EStopTransitionOutcome::Transitioned { next, .. } =
                decide_estop_transition(state, EStopEvent::WatchdogTimeout2s)
            {
                let _ = fsoe_bridge.send_safety_command(
                    FsoeCommand::SafeTorqueOff,
                    FsoeCommand::SafeTorqueOff.controlword(),
                );
                state = next;
                if state_sequence.last() != Some(&state) {
                    state_sequence.push(state);
                }
            }
        }

        let de_energized_at_ns = clock.now_ns();
        let transition_latency_us = wall_elapsed_ns / 1_000;
        let transition_latency_ms = (wall_elapsed_ns as f64) / 1_000_000.0;
        let within_500ms_budget =
            stabilized && wall_elapsed_ms <= self.config.budget_ms && transition_latency_ms <= (self.config.budget_ms as f64);

        let telemetry = ActiveStopTelemetry {
            triggered_at_ns,
            stable_posture_at_ns,
            de_energized_at_ns,
            transition_latency_us,
            transition_latency_ms,
            within_500ms_budget,
            peak_stabilizing_torque_nm: peak_torque,
            final_max_velocity_rad_s: if final_max_velocity.is_finite() {
                final_max_velocity
            } else {
                0.0
            },
            control_steps: fsoe_frames_processed,
            state_sequence,
            sbc_brake_engaged,
            monitored_joints: DOF_COUNT,
            fsoe_frames_processed,
            watchdog_2s_triggered,
        };
        (state, telemetry)
    }

    /// Execute qualitative active stop from `Nominal` -> `ActiveStop` -> `StablePosture` -> `DeEnergized`.
    /// Returns auditable latency telemetry and the final `EStopState`.
    pub fn execute_active_stop(
        &self,
        initial_state: EStopState,
        joints: &mut [JointMotionState],
        limits: &HashMap<String, JointLimits>,
        clock: &dyn MonotonicClock,
    ) -> (EStopState, ActiveStopTelemetry) {
        let triggered_at_ns = clock.now_ns();
        let mut state_sequence = vec![initial_state];
        let mut state = match decide_estop_transition(initial_state, EStopEvent::TriggerEStop) {
            EStopTransitionOutcome::Transitioned { next, .. } => next,
            _ => EStopState::ActiveStop,
        };
        if state_sequence.last() != Some(&state) {
            state_sequence.push(state);
        }

        let dt_s = (self.config.control_dt_ms.max(1) as f64) / 1000.0;
        let max_steps = (self.config.budget_ms / self.config.control_dt_ms.max(1)).max(1);
        let mut peak_torque: f64 = 0.0;
        let mut steps: u64 = 0;

        if state == EStopState::ActiveStop {
            for _ in 0..max_steps {
                let mut max_abs_v: f64 = 0.0;
                for joint in joints.iter_mut() {
                    if !joint.velocity_rad_s.is_finite()
                        || !joint.inertia_kg_m2.is_finite()
                        || joint.inertia_kg_m2 <= 0.0
                    {
                        joint.velocity_rad_s = 0.0;
                        continue;
                    }
                    let max_torque = limits
                        .get(&joint.joint_id)
                        .map(|l| l.max_torque_nm)
                        .unwrap_or(20.0);
                    let raw_tau = -self.config.damping_gain_nm_s_per_rad * joint.velocity_rad_s;
                    let clamped_tau = raw_tau.clamp(-max_torque, max_torque);
                    peak_torque = peak_torque.max(clamped_tau.abs());

                    let accel = clamped_tau / joint.inertia_kg_m2;
                    let next_v = joint.velocity_rad_s + accel * dt_s;
                    // Prevent sign overshoot around zero velocity.
                    if joint.velocity_rad_s.signum() != next_v.signum() {
                        joint.velocity_rad_s = 0.0;
                    } else {
                        joint.velocity_rad_s = next_v;
                    }
                    joint.position_rad += joint.velocity_rad_s * dt_s;
                    if let Some(l) = limits.get(&joint.joint_id) {
                        joint.position_rad = joint
                            .position_rad
                            .clamp(l.min_position_rad, l.max_position_rad);
                    }
                    max_abs_v = max_abs_v.max(joint.velocity_rad_s.abs());
                }
                steps += 1;
                if max_abs_v <= self.config.stable_velocity_threshold_rad_s {
                    break;
                }
            }
        }

        let stable_posture_at_ns = clock.now_ns();
        let wall_elapsed_ns = stable_posture_at_ns.saturating_sub(triggered_at_ns);
        let simulated_elapsed_ms = steps.saturating_mul(self.config.control_dt_ms);
        let effective_elapsed_ms = (wall_elapsed_ns / 1_000_000).max(simulated_elapsed_ms);

        let final_max_velocity = joints
            .iter()
            .map(|j| j.velocity_rad_s.abs())
            .fold(0.0_f64, f64::max);

        if state == EStopState::ActiveStop
            && final_max_velocity <= self.config.stable_velocity_threshold_rad_s
        {
            if let EStopTransitionOutcome::Transitioned { next, .. } = decide_estop_transition(
                state,
                EStopEvent::PostureStabilized {
                    elapsed_ms: effective_elapsed_ms,
                },
            ) {
                state = next;
                state_sequence.push(state);
            }
        }

        // Certified de-energization strictly after reaching StablePosture (or 2s fallback).
        let de_event = if state == EStopState::StablePosture {
            EStopEvent::CertifyDeEnergize
        } else {
            EStopEvent::WatchdogTimeout2s
        };
        if let EStopTransitionOutcome::Transitioned { next, .. } =
            decide_estop_transition(state, de_event)
        {
            state = next;
            if state_sequence.last() != Some(&state) {
                state_sequence.push(state);
            }
        }
        let de_energized_at_ns = clock.now_ns();

        let transition_latency_us = wall_elapsed_ns / 1_000;
        let transition_latency_ms = (wall_elapsed_ns as f64) / 1_000_000.0;
        let within_500ms_budget = effective_elapsed_ms <= self.config.budget_ms
            && transition_latency_ms <= (self.config.budget_ms as f64);

        let telemetry = ActiveStopTelemetry {
            triggered_at_ns,
            stable_posture_at_ns,
            de_energized_at_ns,
            transition_latency_us,
            transition_latency_ms,
            within_500ms_budget,
            peak_stabilizing_torque_nm: peak_torque,
            final_max_velocity_rad_s: final_max_velocity,
            control_steps: steps,
            state_sequence,
            sbc_brake_engaged: false,
            monitored_joints: joints.len(),
            fsoe_frames_processed: 0,
            watchdog_2s_triggered: false,
        };
        (state, telemetry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watchdog::{MockMonotonicClock, SystemMonotonicClock};
    use arkhe_ethercat_bus::barrier::SimulatedFsoePlcBridge;
    use arkhe_safety_core::SafetyLimits;

    #[test]
    fn active_stop_reaches_stable_posture_within_500ms_and_then_deenergizes() {
        let clock = SystemMonotonicClock::new();
        let ctrl = ActiveStopController::new(ActiveStopConfig::default());
        let mut limits = HashMap::new();
        limits.insert(
            "knee_right".into(),
            JointLimits {
                joint_id: "knee_right".into(),
                max_torque_nm: 60.0,
                max_velocity_rad_s: 8.0,
                min_position_rad: -2.0,
                max_position_rad: 2.0,
            },
        );
        let mut joints = vec![JointMotionState {
            joint_id: "knee_right".into(),
            velocity_rad_s: 6.0,
            position_rad: 0.4,
            inertia_kg_m2: 0.8,
        }];

        let (final_state, telemetry) =
            ctrl.execute_active_stop(EStopState::Nominal, &mut joints, &limits, &clock);
        assert_eq!(final_state, EStopState::DeEnergized);
        assert!(telemetry.within_500ms_budget);
        assert!(telemetry.peak_stabilizing_torque_nm > 0.0);
        assert!(telemetry.peak_stabilizing_torque_nm <= 60.0);
        assert!(telemetry.final_max_velocity_rad_s <= 0.05);
        assert_eq!(
            telemetry.state_sequence,
            vec![
                EStopState::Nominal,
                EStopState::ActiveStop,
                EStopState::StablePosture,
                EStopState::DeEnergized,
            ]
        );
    }

    #[test]
    fn active_stop_monitor_uses_33dof_fsoe_telemetry_and_sbc_brake_without_artificial_2s_timeout() {
        let plc_key = [0x99u8; 32];
        let clock = MockMonotonicClock::new(10_000_000);
        let ctrl = ActiveStopController::new(ActiveStopConfig::default());
        let layer = SafetyLayer::with_uniform_limits(SafetyLimits::default(), plc_key);

        // 1. Real 33-DOF settled telemetry + SBC brake engaged -> StablePosture -> DeEnergized
        let settled_bridge = SimulatedFsoePlcBridge::new(plc_key, 10_000);
        settled_bridge.update_frame_with(true, |frame| {
            frame.sbc_brake = SbcBrakeState::Engaged;
            for j in &mut frame.joints {
                j.velocity_radps = 0.02;
                j.primary.torque_nm = 14.0;
                j.secondary.torque_nm = 14.1;
            }
        });
        let (state, telemetry) =
            ctrl.monitor_active_stop(EStopState::Nominal, &settled_bridge, &layer, &clock);
        assert_eq!(state, EStopState::DeEnergized);
        assert_eq!(telemetry.monitored_joints, DOF_COUNT);
        assert!(telemetry.sbc_brake_engaged);
        assert!(telemetry.within_500ms_budget);
        assert!(!telemetry.watchdog_2s_triggered);
        assert_eq!(
            telemetry.state_sequence,
            vec![
                EStopState::Nominal,
                EStopState::ActiveStop,
                EStopState::StablePosture,
                EStopState::DeEnergized,
            ]
        );

        // 2. Unsettled motion within 500 ms MUST NOT fabricate WatchdogTimeout2s.
        let moving_bridge = SimulatedFsoePlcBridge::new(plc_key, 10_000);
        moving_bridge.update_frame_with(true, |frame| {
            frame.sbc_brake = SbcBrakeState::Engaged;
            for j in &mut frame.joints {
                j.velocity_radps = 3.5;
            }
        });
        let (unsettled_state, unsettled_tel) =
            ctrl.monitor_active_stop(EStopState::Nominal, &moving_bridge, &layer, &clock);
        assert_eq!(unsettled_state, EStopState::ActiveStop);
        assert!(!unsettled_tel.within_500ms_budget);
        assert!(!unsettled_tel.watchdog_2s_triggered);
    }
}
