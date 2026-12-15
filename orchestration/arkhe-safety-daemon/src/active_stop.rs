//! Controlador de parada ativa qualitativa sobre feedback físico das 33 juntas
//! e atuação real de freios mecânicos SBC (`CG-5`, `CG-6`).
//!
//! Em vez de integrar dinâmica sintética em memória ou fabricar `WatchdogTimeout2s`
//! após 500 ms, [`ActiveStopController`] lê o feedback das 33 juntas, aplica torques
//! de amortecimento limitados e aciona os freios físicos `SbcBrakeDriver` até
//! confirmar `StablePosture` (`|v| <= stable_velocity_threshold_rad_s`) dentro de
//! `<= 500 ms`, certificando então `DeEnergized`.

use crate::{clamp::JointLimits, watchdog::MonotonicClock};
use arkhe_kernel::kill_switch_model::{
    decide_estop_transition, EStopEvent, EStopState, EStopTransitionOutcome, ACTIVE_STOP_BUDGET_MS,
};
use arkhe_safety_core::{BrakeState, SbcBrakeDriver, DOF_COUNT, WATCHDOG_DE_ENERGIZED_MS};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JointMotionState {
    pub joint_id: String,
    pub velocity_rad_s: f64,
    pub position_rad: f64,
    pub inertia_kg_m2: f64,
}

/// Leitura de feedback físico por junta consumida pelo controlador de parada ativa de 33 DOF.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct JointMotionFeedback {
    pub joint_index: u8,
    pub velocity_rad_s: f64,
    pub position_rad: f64,
    pub max_torque_nm: f64,
}

impl Default for JointMotionFeedback {
    fn default() -> Self {
        Self {
            joint_index: 0,
            velocity_rad_s: 0.0,
            position_rad: 0.0,
            max_torque_nm: 20.0,
        }
    }
}

/// Interface física de 33 DOF combinando leitura de feedback real, aplicação de torque
/// de amortecimento e atuação dos freios mecânicos SBC (`SbcBrakeDriver`).
pub trait ActiveStopHardwareInterface: SbcBrakeDriver {
    /// Lê o feedback físico atual das 33 juntas no barramento EtherCAT / MCU de segurança.
    fn read_33dof_feedback(&mut self) -> Result<[JointMotionFeedback; DOF_COUNT], String>;

    /// Aplica os 33 torques de amortecimento limitados nos atuadores durante `ActiveStop`.
    fn apply_33dof_damping_torques(&mut self, torques_nm: &[f64; DOF_COUNT]) -> Result<(), String>;
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ActiveStopConfig {
    /// Ganho de amortecimento de velocidade `k_d` (N·m·s/rad) para frenagem qualitativa.
    pub damping_gain_nm_s_per_rad: f64,
    /// Limiar abaixo do qual a velocidade articular é considerada mecanicamente estável (rad/s).
    pub stable_velocity_threshold_rad_s: f64,
    /// Passo discreto de controle (ms) do laço de parada ativa (1 kHz = 1 ms).
    pub control_dt_ms: u64,
    /// Orçamento de latência em milissegundos (500 ms conforme CG-6).
    pub budget_ms: u64,
}

impl Default for ActiveStopConfig {
    fn default() -> Self {
        Self {
            damping_gain_nm_s_per_rad: 25.0,
            stable_velocity_threshold_rad_s: 0.05,
            control_dt_ms: 1,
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
}

pub struct ActiveStopController {
    config: ActiveStopConfig,
}

impl ActiveStopController {
    pub fn new(config: ActiveStopConfig) -> Self {
        Self { config }
    }

    /// Executa parada ativa real sobre o feedback das 33 juntas e atuação física dos freios SBC.
    ///
    /// Nunca integra dinâmica sintética em memória e nunca fabrica `WatchdogTimeout2s` após
    /// 500 ms: só emite `WatchdogTimeout2s` se o relógio monotônico real atingir `>= 2000 ms`.
    pub fn execute_active_stop_33dof(
        &self,
        initial_state: EStopState,
        hw: &mut dyn ActiveStopHardwareInterface,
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

        // Engaja imediatamente os freios físicos SBC ao entrar em parada ativa.
        let _ = hw.engage_brakes();

        let max_steps = (self.config.budget_ms / self.config.control_dt_ms.max(1)).max(1);
        let mut peak_torque: f64 = 0.0;
        let mut steps: u64 = 0;
        let mut final_max_velocity: f64 = f64::INFINITY;
        let mut stabilized = false;

        if state == EStopState::ActiveStop {
            for _ in 0..max_steps {
                let Ok(feedback) = hw.read_33dof_feedback() else {
                    // Fail-closed: falha de leitura mantém freios SBC engajados e comanda torque zero.
                    let _ = hw.engage_brakes();
                    let _ = hw.apply_33dof_damping_torques(&[0.0; DOF_COUNT]);
                    break;
                };

                let mut torques = [0.0_f64; DOF_COUNT];
                let mut max_abs_v: f64 = 0.0;
                let mut all_finite = true;

                for (i, fb) in feedback.iter().enumerate() {
                    if !fb.velocity_rad_s.is_finite()
                        || !fb.position_rad.is_finite()
                        || !fb.max_torque_nm.is_finite()
                        || fb.max_torque_nm <= 0.0
                    {
                        all_finite = false;
                        torques[i] = 0.0;
                        continue;
                    }
                    let raw_tau = -self.config.damping_gain_nm_s_per_rad * fb.velocity_rad_s;
                    let clamped_tau = raw_tau.clamp(-fb.max_torque_nm, fb.max_torque_nm);
                    torques[i] = clamped_tau;
                    peak_torque = peak_torque.max(clamped_tau.abs());
                    max_abs_v = max_abs_v.max(fb.velocity_rad_s.abs());
                }

                if hw.apply_33dof_damping_torques(&torques).is_err() {
                    let _ = hw.engage_brakes();
                    break;
                }

                steps += 1;
                final_max_velocity = if all_finite {
                    max_abs_v
                } else {
                    f64::INFINITY
                };

                if all_finite
                    && final_max_velocity <= self.config.stable_velocity_threshold_rad_s
                    && hw.brake_state() == BrakeState::Engaged
                {
                    stabilized = true;
                    break;
                }
            }
        }

        let stable_posture_at_ns = clock.now_ns();
        let wall_elapsed_ns = stable_posture_at_ns.saturating_sub(triggered_at_ns);
        let effective_elapsed_ms = wall_elapsed_ns / 1_000_000;

        if state == EStopState::ActiveStop && stabilized {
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

        // Desenergização certificada SOMENTE após StablePosture ou timeout real de 2000 ms.
        // Nunca fabrica WatchdogTimeout2s artificialmente após 500 ms.
        if state == EStopState::StablePosture {
            if let EStopTransitionOutcome::Transitioned { next, .. } =
                decide_estop_transition(state, EStopEvent::CertifyDeEnergize)
            {
                state = next;
                if state_sequence.last() != Some(&state) {
                    state_sequence.push(state);
                }
            }
        } else if effective_elapsed_ms >= WATCHDOG_DE_ENERGIZED_MS {
            if let EStopTransitionOutcome::Transitioned { next, .. } =
                decide_estop_transition(state, EStopEvent::WatchdogTimeout2s)
            {
                state = next;
                if state_sequence.last() != Some(&state) {
                    state_sequence.push(state);
                }
            }
        }

        let de_energized_at_ns = clock.now_ns();
        let transition_latency_us = wall_elapsed_ns / 1_000;
        let transition_latency_ms = (wall_elapsed_ns as f64) / 1_000_000.0;
        let within_500ms_budget = stabilized
            && effective_elapsed_ms <= self.config.budget_ms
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
        };
        (state, telemetry)
    }

    /// Avalia parada ativa sobre o snapshot de feedback de juntas sem integração sintética
    /// de Euler e sem fabricação artificial de `WatchdogTimeout2s` após 500 ms.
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

        let mut peak_torque: f64 = 0.0;
        let mut max_abs_v: f64 = 0.0;
        let mut all_finite = true;
        for joint in joints.iter() {
            if !joint.velocity_rad_s.is_finite() || !joint.position_rad.is_finite() {
                all_finite = false;
                continue;
            }
            let max_torque = limits
                .get(&joint.joint_id)
                .map(|l| l.max_torque_nm)
                .unwrap_or(20.0);
            let clamped_tau = (-self.config.damping_gain_nm_s_per_rad * joint.velocity_rad_s)
                .clamp(-max_torque, max_torque);
            peak_torque = peak_torque.max(clamped_tau.abs());
            max_abs_v = max_abs_v.max(joint.velocity_rad_s.abs());
        }

        let final_max_velocity = if all_finite { max_abs_v } else { f64::INFINITY };
        let stable_posture_at_ns = clock.now_ns();
        let wall_elapsed_ns = stable_posture_at_ns.saturating_sub(triggered_at_ns);
        let effective_elapsed_ms = wall_elapsed_ns / 1_000_000;
        let stabilized =
            all_finite && final_max_velocity <= self.config.stable_velocity_threshold_rad_s;

        if state == EStopState::ActiveStop && stabilized {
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

        if state == EStopState::StablePosture {
            if let EStopTransitionOutcome::Transitioned { next, .. } =
                decide_estop_transition(state, EStopEvent::CertifyDeEnergize)
            {
                state = next;
                if state_sequence.last() != Some(&state) {
                    state_sequence.push(state);
                }
            }
        } else if effective_elapsed_ms >= WATCHDOG_DE_ENERGIZED_MS {
            if let EStopTransitionOutcome::Transitioned { next, .. } =
                decide_estop_transition(state, EStopEvent::WatchdogTimeout2s)
            {
                state = next;
                if state_sequence.last() != Some(&state) {
                    state_sequence.push(state);
                }
            }
        }

        let de_energized_at_ns = clock.now_ns();
        let transition_latency_us = wall_elapsed_ns / 1_000;
        let transition_latency_ms = (wall_elapsed_ns as f64) / 1_000_000.0;
        let within_500ms_budget = stabilized && effective_elapsed_ms <= self.config.budget_ms;

        (
            state,
            ActiveStopTelemetry {
                triggered_at_ns,
                stable_posture_at_ns,
                de_energized_at_ns,
                transition_latency_us,
                transition_latency_ms,
                within_500ms_budget,
                peak_stabilizing_torque_nm: peak_torque,
                final_max_velocity_rad_s: final_max_velocity,
                control_steps: u64::from(!joints.is_empty()),
                state_sequence,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watchdog::SystemMonotonicClock;
    use arkhe_safety_core::BrakeDriverError;

    struct Test33DofHardwareRig {
        feedback: [JointMotionFeedback; DOF_COUNT],
        brakes: BrakeState,
        brake_engage_calls: u64,
        stalled: bool,
    }

    impl Test33DofHardwareRig {
        fn new(initial_velocity: f64, stalled: bool) -> Self {
            Self {
                feedback: core::array::from_fn(|i| JointMotionFeedback {
                    joint_index: i as u8,
                    velocity_rad_s: initial_velocity,
                    position_rad: 0.25,
                    max_torque_nm: 60.0,
                }),
                brakes: BrakeState::Released,
                brake_engage_calls: 0,
                stalled,
            }
        }
    }

    impl SbcBrakeDriver for Test33DofHardwareRig {
        fn engage_brakes(&mut self) -> Result<(), BrakeDriverError> {
            self.brakes = BrakeState::Engaged;
            self.brake_engage_calls += 1;
            Ok(())
        }

        fn release_brakes(&mut self) -> Result<(), BrakeDriverError> {
            self.brakes = BrakeState::Released;
            Ok(())
        }

        fn brake_state(&self) -> BrakeState {
            self.brakes
        }
    }

    impl ActiveStopHardwareInterface for Test33DofHardwareRig {
        fn read_33dof_feedback(&mut self) -> Result<[JointMotionFeedback; DOF_COUNT], String> {
            Ok(self.feedback)
        }

        fn apply_33dof_damping_torques(
            &mut self,
            torques_nm: &[f64; DOF_COUNT],
        ) -> Result<(), String> {
            if self.stalled {
                return Ok(());
            }
            // Simula resposta física do atuador + freio SBC engajado exclusivamente no harness de teste.
            for i in 0..DOF_COUNT {
                let decel = torques_nm[i] / 0.8;
                let next_v = self.feedback[i].velocity_rad_s + decel * 0.001;
                self.feedback[i].velocity_rad_s =
                    if next_v.signum() != self.feedback[i].velocity_rad_s.signum() {
                        0.0
                    } else {
                        next_v * 0.92
                    };
            }
            Ok(())
        }
    }

    #[test]
    fn active_stop_33dof_engages_sbc_brakes_reaches_stable_posture_and_deenergizes() {
        let clock = SystemMonotonicClock::new();
        let ctrl = ActiveStopController::new(ActiveStopConfig::default());
        let mut rig = Test33DofHardwareRig::new(6.0, false);

        let (final_state, telemetry) =
            ctrl.execute_active_stop_33dof(EStopState::Nominal, &mut rig, &clock);
        assert_eq!(final_state, EStopState::DeEnergized);
        assert_eq!(rig.brake_state(), BrakeState::Engaged);
        assert!(rig.brake_engage_calls >= 1);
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
    fn active_stop_does_not_fabricate_watchdog_timeout_2s_after_500ms_stall() {
        let clock = SystemMonotonicClock::new();
        let ctrl = ActiveStopController::new(ActiveStopConfig::default());
        let mut rig = Test33DofHardwareRig::new(5.0, true);

        let (final_state, telemetry) =
            ctrl.execute_active_stop_33dof(EStopState::Nominal, &mut rig, &clock);
        // Sem estabilização e sem decorrer 2 s reais, NÃO fabrica WatchdogTimeout2s.
        assert_eq!(final_state, EStopState::ActiveStop);
        assert_eq!(rig.brake_state(), BrakeState::Engaged);
        assert!(!telemetry.within_500ms_budget);
        assert_eq!(
            telemetry.state_sequence,
            vec![EStopState::Nominal, EStopState::ActiveStop]
        );
    }
}
