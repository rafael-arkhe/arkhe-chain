//! Hierarchical monotonic-clock watchdog (CG-4).
//!
//! Operates strictly on a monotonic clock (`CLOCK_MONOTONIC` / `std::time::Instant`)
//! with zero SQLite I/O in the control path:
//! - `10 ms`  (`TICK_SUPERVISION_NS`): tick supervision warning
//! - `500 ms` (`ACTIVE_STOP_ESCALATION_NS`): escalation to `EStopState::ActiveStop`
//! - `2 s`    (`CERTIFIED_DEENERGIZE_NS`): certified escalation to `EStopState::DeEnergized`

use arkhe_gate::WatchdogStage;
use arkhe_kernel::kill_switch_model::{
    decide_estop_transition, EStopEvent, EStopState, EStopTransitionOutcome, SafetyCallerRole,
};
use serde::{Deserialize, Serialize};
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

/// 10 ms tick supervision threshold (nanoseconds).
pub const TICK_SUPERVISION_NS: u64 = 10_000_000;
/// 500 ms active-stop escalation threshold (nanoseconds).
pub const ACTIVE_STOP_ESCALATION_NS: u64 = 500_000_000;
/// 2 s certified de-energization threshold (nanoseconds).
pub const CERTIFIED_DEENERGIZE_NS: u64 = 2_000_000_000;

/// Abstraction over a strictly monotonic nanosecond clock.
pub trait MonotonicClock: Send + Sync {
    fn now_ns(&self) -> u64;
}

/// Production monotonic clock backed by `std::time::Instant` (`CLOCK_MONOTONIC` on Linux).
pub struct SystemMonotonicClock {
    origin: Instant,
}

impl SystemMonotonicClock {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemMonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClock for SystemMonotonicClock {
    fn now_ns(&self) -> u64 {
        self.origin.elapsed().as_nanos().min(u64::MAX as u128) as u64
    }
}

/// Deterministic mock monotonic clock for unit and fault-injection tests.
pub struct MockMonotonicClock {
    now_ns: AtomicU64,
}

impl MockMonotonicClock {
    pub fn new(initial_ns: u64) -> Self {
        Self {
            now_ns: AtomicU64::new(initial_ns),
        }
    }

    pub fn advance_ns(&self, delta_ns: u64) -> u64 {
        self.now_ns.fetch_add(delta_ns, Ordering::SeqCst) + delta_ns
    }

    pub fn advance_ms(&self, delta_ms: u64) -> u64 {
        self.advance_ns(delta_ms.saturating_mul(1_000_000))
    }

    pub fn set_ns(&self, value_ns: u64) {
        self.now_ns.store(value_ns, Ordering::SeqCst);
    }
}

impl MonotonicClock for MockMonotonicClock {
    fn now_ns(&self) -> u64 {
        self.now_ns.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WatchdogLevel {
    Healthy,
    TickWarning,
    ActiveStopEscalated,
    CertifiedDeEnergized,
    ClockFault,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchdogThresholds {
    pub tick_warning_ns: u64,
    pub active_stop_ns: u64,
    pub de_energize_ns: u64,
}

impl Default for WatchdogThresholds {
    fn default() -> Self {
        Self {
            tick_warning_ns: TICK_SUPERVISION_NS,
            active_stop_ns: ACTIVE_STOP_ESCALATION_NS,
            de_energize_ns: CERTIFIED_DEENERGIZE_NS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchdogEvaluation {
    pub elapsed_ns: u64,
    pub level: WatchdogLevel,
    pub recommended_event: Option<EStopEvent>,
}

#[derive(Debug, Clone)]
pub struct HierarchicalWatchdog {
    thresholds: WatchdogThresholds,
    last_heartbeat_ns: u64,
    last_observed_ns: u64,
    last_seq: u64,
    tick_warnings: u64,
}

impl HierarchicalWatchdog {
    pub fn new(initial_now_ns: u64, thresholds: WatchdogThresholds) -> Self {
        Self {
            thresholds,
            last_heartbeat_ns: initial_now_ns,
            last_observed_ns: initial_now_ns,
            last_seq: 0,
            tick_warnings: 0,
        }
    }

    pub fn thresholds(&self) -> WatchdogThresholds {
        self.thresholds
    }

    pub fn tick_warnings(&self) -> u64 {
        self.tick_warnings
    }

    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    /// Record a new heartbeat from the supervised Arkhe process.
    /// Fails closed if the monotonic clock regresses.
    pub fn record_heartbeat(&mut self, now_ns: u64, seq: u64) -> Result<(), &'static str> {
        if now_ns < self.last_observed_ns {
            return Err("monotonic_clock_regression");
        }
        self.last_observed_ns = now_ns;
        self.last_heartbeat_ns = now_ns;
        self.last_seq = seq;
        Ok(())
    }

    /// Evaluate elapsed time since the last heartbeat against the 10 ms / 500 ms / 2 s hierarchy.
    pub fn evaluate(&mut self, now_ns: u64) -> WatchdogEvaluation {
        if now_ns < self.last_observed_ns || now_ns < self.last_heartbeat_ns {
            return WatchdogEvaluation {
                elapsed_ns: 0,
                level: WatchdogLevel::ClockFault,
                recommended_event: Some(EStopEvent::TelemetryCorrupted),
            };
        }
        self.last_observed_ns = now_ns;
        let elapsed_ns = now_ns - self.last_heartbeat_ns;

        if elapsed_ns >= self.thresholds.de_energize_ns {
            WatchdogEvaluation {
                elapsed_ns,
                level: WatchdogLevel::CertifiedDeEnergized,
                recommended_event: Some(EStopEvent::WatchdogTimeout2s),
            }
        } else if elapsed_ns >= self.thresholds.active_stop_ns {
            WatchdogEvaluation {
                elapsed_ns,
                level: WatchdogLevel::ActiveStopEscalated,
                recommended_event: Some(EStopEvent::HeartbeatTimeout500ms),
            }
        } else if elapsed_ns >= self.thresholds.tick_warning_ns {
            self.tick_warnings = self.tick_warnings.saturating_add(1);
            WatchdogEvaluation {
                elapsed_ns,
                level: WatchdogLevel::TickWarning,
                recommended_event: Some(EStopEvent::HeartbeatTickWarning),
            }
        } else {
            WatchdogEvaluation {
                elapsed_ns,
                level: WatchdogLevel::Healthy,
                recommended_event: None,
            }
        }
    }
}

/// Resultado de um tick de arbitragem do [`WatchdogArbitrator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchdogTickOutcome {
    pub prev_stage: WatchdogStage,
    pub stage: WatchdogStage,
    pub stage_changed: bool,
    pub level: WatchdogLevel,
    pub safety_state: EStopState,
    pub onchain_newly_expired: bool,
    pub external_heartbeat_expired: bool,
}

/// Árbitro único e monotônico de segurança para estado de E-stop, estágio/nível do
/// watchdog local e validade de heartbeats on-chain/externos (`CG-4`, `CG-5`).
///
/// Sob qualquer falha (E-stop, timeout de watchdog, expiração de TTL on-chain ou externo,
/// regressão de relógio ou falha de auditoria), o árbitro só escala monotonicamente e só
/// retorna ao estado nominal após [`Self::operator_reset`] autenticado.
#[derive(Debug, Clone)]
pub struct WatchdogArbitrator {
    safety_state: EStopState,
    watchdog: HierarchicalWatchdog,
    level: WatchdogLevel,
    stage: WatchdogStage,
    onchain_enforced: bool,
    onchain_ttl_deadline_ns: Option<u64>,
    onchain_heartbeat_fresh: bool,
    onchain_expiry_escalated: bool,
    external_enforced: bool,
    external_deadline_ns: Option<u64>,
}

impl WatchdogArbitrator {
    /// Cria um árbitro nominal inicializado em `initial_now_ns`.
    pub fn new(initial_now_ns: u64, thresholds: WatchdogThresholds) -> Self {
        Self {
            safety_state: EStopState::Nominal,
            watchdog: HierarchicalWatchdog::new(initial_now_ns, thresholds),
            level: WatchdogLevel::Healthy,
            stage: WatchdogStage::Nominal,
            onchain_enforced: false,
            onchain_ttl_deadline_ns: None,
            onchain_heartbeat_fresh: true,
            onchain_expiry_escalated: false,
            external_enforced: false,
            external_deadline_ns: None,
        }
    }

    #[inline]
    fn level_severity(level: WatchdogLevel) -> u8 {
        match level {
            WatchdogLevel::Healthy => 0,
            WatchdogLevel::TickWarning => 1,
            WatchdogLevel::ActiveStopEscalated => 2,
            WatchdogLevel::ClockFault => 3,
            WatchdogLevel::CertifiedDeEnergized => 4,
        }
    }

    #[inline]
    fn escalate_stage(&mut self, candidate: WatchdogStage) {
        if candidate.as_u8() > self.stage.as_u8() {
            self.stage = candidate;
        }
    }

    #[inline]
    fn escalate_level(&mut self, candidate: WatchdogLevel) {
        if Self::level_severity(candidate) > Self::level_severity(self.level) {
            self.level = candidate;
        }
    }

    pub fn safety_state(&self) -> EStopState {
        self.safety_state
    }

    pub fn level(&self) -> WatchdogLevel {
        self.level
    }

    pub fn stage(&self) -> WatchdogStage {
        self.stage
    }

    pub fn onchain_enforced(&self) -> bool {
        self.onchain_enforced
    }

    /// Configura a supervisão obrigatória de heartbeat on-chain com TTL inicial opcional.
    pub fn configure_onchain_heartbeat(&mut self, now_ns: u64, initial_ttl_ms: Option<u64>) {
        self.onchain_enforced = true;
        if let Some(ttl_ms) = initial_ttl_ms {
            self.onchain_ttl_deadline_ns =
                Some(now_ns.saturating_add(ttl_ms.saturating_mul(1_000_000)));
            self.onchain_heartbeat_fresh = true;
            self.onchain_expiry_escalated = false;
        } else {
            self.onchain_ttl_deadline_ns = None;
            self.onchain_heartbeat_fresh = false;
        }
    }

    /// Atualiza o prazo de validade do heartbeat on-chain autenticado sem limpar falhas latched.
    pub fn refresh_onchain_heartbeat(&mut self, now_ns: u64, ttl_ms: u64) {
        self.onchain_ttl_deadline_ns =
            Some(now_ns.saturating_add(ttl_ms.saturating_mul(1_000_000)));
        self.onchain_heartbeat_fresh = true;
        self.onchain_expiry_escalated = false;
    }

    /// Retorna `true` se a supervisão on-chain estiver desabilitada ou dentro do TTL em `now_ns`.
    pub fn is_onchain_fresh(&self, now_ns: u64) -> bool {
        if !self.onchain_enforced {
            return true;
        }
        self.onchain_heartbeat_fresh
            && match self.onchain_ttl_deadline_ns {
                Some(deadline_ns) => now_ns < deadline_ns,
                None => false,
            }
    }

    /// Retorna o tempo restante (ms) do heartbeat on-chain quando a supervisão está habilitada.
    pub fn onchain_ttl_remaining_ms(&self, now_ns: u64) -> Option<u64> {
        if !self.onchain_enforced {
            return None;
        }
        self.onchain_ttl_deadline_ns
            .map(|deadline| deadline.saturating_sub(now_ns) / 1_000_000)
    }

    /// Avalia a validade do heartbeat on-chain em `now_ns`, escalando monotonicamente para
    /// `ActiveStop` quando expirado. Retorna `(fresh, newly_expired)`.
    pub fn check_onchain_freshness(&mut self, now_ns: u64) -> (bool, bool) {
        if !self.onchain_enforced {
            return (true, false);
        }
        let expired = !self.onchain_heartbeat_fresh
            || match self.onchain_ttl_deadline_ns {
                Some(deadline_ns) => now_ns >= deadline_ns,
                None => true,
            };
        if expired {
            self.onchain_heartbeat_fresh = false;
            self.apply_estop_event(EStopEvent::TriggerEStop);
            self.escalate_stage(WatchdogStage::ActiveStop);
            let newly_expired = !self.onchain_expiry_escalated;
            self.onchain_expiry_escalated = true;
            (false, newly_expired)
        } else {
            (true, false)
        }
    }

    /// Atualiza o prazo do heartbeat externo autenticado.
    pub fn refresh_external_heartbeat(&mut self, now_ns: u64, ttl_secs: u64) {
        self.external_enforced = true;
        self.external_deadline_ns =
            Some(now_ns.saturating_add(ttl_secs.saturating_mul(1_000_000_000)));
    }

    /// Marca falha imediata no heartbeat externo e escala monotonicamente para `ActiveStop`.
    pub fn fail_external_heartbeat(&mut self) {
        self.external_enforced = true;
        self.external_deadline_ns = Some(0);
        self.escalate_fault(EStopEvent::TriggerEStop, WatchdogStage::ActiveStop);
    }

    /// Retorna `(fresh, remaining_secs)` para o heartbeat externo em `now_ns`.
    pub fn external_heartbeat_snapshot(&self, now_ns: u64) -> (bool, Option<u64>) {
        if !self.external_enforced {
            return (true, None);
        }
        match self.external_deadline_ns {
            Some(deadline_ns) if now_ns <= deadline_ns => {
                let remaining_secs = deadline_ns.saturating_sub(now_ns) / 1_000_000_000;
                (true, Some(remaining_secs))
            }
            _ => (false, Some(0)),
        }
    }

    /// Avalia a validade do heartbeat externo em `now_ns`, escalando monotonicamente para
    /// `ActiveStop` quando expirado.
    pub fn check_external_freshness(&mut self, now_ns: u64) -> bool {
        let (fresh, _) = self.external_heartbeat_snapshot(now_ns);
        if !fresh {
            self.escalate_fault(EStopEvent::TriggerEStop, WatchdogStage::ActiveStop);
        }
        fresh
    }

    /// Retorna `true` somente quando E-stop, nível/estágio do watchdog e heartbeats on-chain e
    /// externos estão simultaneamente nominais em `now_ns`.
    pub fn is_nominal_at(&self, now_ns: u64) -> bool {
        let (ext_fresh, _) = self.external_heartbeat_snapshot(now_ns);
        self.safety_state == EStopState::Nominal
            && self.level == WatchdogLevel::Healthy
            && self.stage == WatchdogStage::Nominal
            && self.is_onchain_fresh(now_ns)
            && ext_fresh
    }

    /// Aplica um evento na máquina formal de E-stop mantendo a transição retornada.
    pub fn apply_estop_event(&mut self, event: EStopEvent) -> EStopTransitionOutcome {
        let outcome = decide_estop_transition(self.safety_state, event);
        if let EStopTransitionOutcome::Transitioned { next, .. } = outcome {
            self.safety_state = next;
        }
        outcome
    }

    /// Escala monotonicamente E-stop e estágio mínimo do watchdog sob falha.
    pub fn escalate_fault(&mut self, event: EStopEvent, min_stage: WatchdogStage) {
        self.apply_estop_event(event);
        self.escalate_stage(min_stage);
    }

    /// Registra o estado não-nominal produzido pelo controlador de parada ativa (`TriggerEStop`),
    /// garantindo que `stage` nunca regrida abaixo de `min_stage`.
    pub fn record_estop_state(&mut self, next_state: EStopState, min_stage: WatchdogStage) {
        if next_state != EStopState::Nominal {
            self.safety_state = next_state;
        }
        self.escalate_stage(min_stage);
    }

    /// Registra um heartbeat local monotônico.
    ///
    /// Sob E-stop, falha de relógio, estágio `GuidedFalling`/`DeEnergized` ou expiração de
    /// heartbeat on-chain/externo, o heartbeat local **não** limpa `stage` nem `level`
    /// (apenas [`Self::operator_reset`] pode restaurar o estado nominal).
    pub fn record_local_heartbeat(&mut self, now_ns: u64, seq: u64) -> Result<(), &'static str> {
        match self.watchdog.record_heartbeat(now_ns, seq) {
            Ok(()) => {
                let (ext_fresh, _) = self.external_heartbeat_snapshot(now_ns);
                let under_fault = self.safety_state != EStopState::Nominal
                    || self.level == WatchdogLevel::ClockFault
                    || self.stage.as_u8() >= WatchdogStage::GuidedFalling.as_u8()
                    || !self.is_onchain_fresh(now_ns)
                    || !ext_fresh;
                if !under_fault {
                    self.level = WatchdogLevel::Healthy;
                    self.stage = WatchdogStage::Nominal;
                }
                Ok(())
            }
            Err(err) => {
                self.apply_estop_event(EStopEvent::TelemetryCorrupted);
                self.escalate_level(WatchdogLevel::ClockFault);
                self.escalate_stage(WatchdogStage::ActiveStop);
                Err(err)
            }
        }
    }

    /// Executa um tick de supervisão monotônico combinando TTL on-chain, TTL externo e watchdog
    /// local sem jamais regredir `stage` ou `level` sob falha.
    pub fn tick(&mut self, now_ns: u64) -> WatchdogTickOutcome {
        let prev_stage = self.stage;
        let (_, onchain_newly_expired) = self.check_onchain_freshness(now_ns);
        let external_heartbeat_expired = !self.check_external_freshness(now_ns);

        let eval = self.watchdog.evaluate(now_ns);
        let local_stage = if eval.level == WatchdogLevel::ClockFault {
            WatchdogStage::ActiveStop
        } else {
            WatchdogStage::from_elapsed_ms(eval.elapsed_ns / 1_000_000)
        };

        self.escalate_stage(local_stage);
        self.escalate_level(eval.level);

        if let Some(event) = eval.recommended_event {
            self.apply_estop_event(event);
        }

        WatchdogTickOutcome {
            prev_stage,
            stage: self.stage,
            stage_changed: self.stage != prev_stage,
            level: self.level,
            safety_state: self.safety_state,
            onchain_newly_expired,
            external_heartbeat_expired,
        }
    }

    /// Único caminho autorizado para limpar estágio/nível do watchdog e retornar para `Nominal`.
    pub fn operator_reset(
        &mut self,
        caller: SafetyCallerRole,
        now_ns: u64,
    ) -> EStopTransitionOutcome {
        let outcome =
            decide_estop_transition(self.safety_state, EStopEvent::OperatorReset { caller });
        if let EStopTransitionOutcome::Transitioned { next, .. } = outcome {
            self.safety_state = next;
            let last_seq = self.watchdog.last_seq();
            let _ = self.watchdog.record_heartbeat(now_ns, last_seq);
            self.level = WatchdogLevel::Healthy;
            self.stage = WatchdogStage::Nominal;
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hierarchical_thresholds_trigger_at_10ms_500ms_and_2s() {
        let clock = MockMonotonicClock::new(1_000_000_000);
        let mut wd = HierarchicalWatchdog::new(clock.now_ns(), WatchdogThresholds::default());

        // 5 ms: healthy
        clock.advance_ms(5);
        let e0 = wd.evaluate(clock.now_ns());
        assert_eq!(e0.level, WatchdogLevel::Healthy);
        assert_eq!(e0.recommended_event, None);

        // 10 ms: tick supervision alert
        clock.advance_ms(5);
        let e1 = wd.evaluate(clock.now_ns());
        assert_eq!(e1.level, WatchdogLevel::TickWarning);
        assert_eq!(e1.recommended_event, Some(EStopEvent::HeartbeatTickWarning));
        assert_eq!(wd.tick_warnings(), 1);

        // 500 ms: active stop escalation
        clock.advance_ms(490);
        let e2 = wd.evaluate(clock.now_ns());
        assert_eq!(e2.level, WatchdogLevel::ActiveStopEscalated);
        assert_eq!(
            e2.recommended_event,
            Some(EStopEvent::HeartbeatTimeout500ms)
        );

        // 2000 ms (2 s): certified de-energization
        clock.advance_ms(1_500);
        let e3 = wd.evaluate(clock.now_ns());
        assert_eq!(e3.level, WatchdogLevel::CertifiedDeEnergized);
        assert_eq!(e3.recommended_event, Some(EStopEvent::WatchdogTimeout2s));
    }

    #[test]
    fn clock_regression_fails_closed() {
        let mut wd = HierarchicalWatchdog::new(10_000, WatchdogThresholds::default());
        let eval = wd.evaluate(5_000);
        assert_eq!(eval.level, WatchdogLevel::ClockFault);
        assert_eq!(eval.recommended_event, Some(EStopEvent::TelemetryCorrupted));
    }

    #[test]
    fn arbitrator_preserves_active_stop_on_onchain_expiry_and_requires_operator_reset() {
        let clock = MockMonotonicClock::new(1_000_000_000);
        let mut arb = WatchdogArbitrator::new(clock.now_ns(), WatchdogThresholds::default());
        arb.configure_onchain_heartbeat(clock.now_ns(), Some(50));

        // Avança 60 ms -> TTL on-chain expira; heartbeat local fresco não pode rebaixar ActiveStop.
        clock.advance_ms(60);
        assert!(arb.record_local_heartbeat(clock.now_ns(), 1).is_ok());

        let t1 = arb.tick(clock.now_ns());
        assert_eq!(t1.stage, WatchdogStage::ActiveStop);
        assert!(t1.stage_changed);
        assert!(t1.onchain_newly_expired);
        assert_eq!(t1.safety_state, EStopState::ActiveStop);

        // Segundo tick com heartbeat local fresco mantém ActiveStop sem duplicar expiração.
        let t2 = arb.tick(clock.now_ns());
        assert_eq!(t2.stage, WatchdogStage::ActiveStop);
        assert!(!t2.stage_changed);
        assert!(!t2.onchain_newly_expired);

        // Heartbeat local sob E-stop não limpa stage.
        assert!(arb.record_local_heartbeat(clock.now_ns(), 2).is_ok());
        assert_eq!(arb.stage(), WatchdogStage::ActiveStop);

        // Escala até DeEnergized e confirma que apenas OperatorReset restaura Nominal.
        clock.advance_ms(2_100);
        let t3 = arb.tick(clock.now_ns());
        assert_eq!(t3.stage, WatchdogStage::DeEnergized);
        assert_eq!(t3.safety_state, EStopState::DeEnergized);

        assert!(arb.record_local_heartbeat(clock.now_ns(), 3).is_ok());
        assert_eq!(arb.stage(), WatchdogStage::DeEnergized);

        arb.refresh_onchain_heartbeat(clock.now_ns(), 1_000);
        let reset = arb.operator_reset(SafetyCallerRole::ExternalSafetyOperator, clock.now_ns());
        assert!(matches!(
            reset,
            EStopTransitionOutcome::Transitioned {
                next: EStopState::Nominal,
                ..
            }
        ));
        assert_eq!(arb.safety_state(), EStopState::Nominal);
        assert_eq!(arb.stage(), WatchdogStage::Nominal);
        assert_eq!(arb.level(), WatchdogLevel::Healthy);
        assert!(arb.is_nominal_at(clock.now_ns()));
    }
}
