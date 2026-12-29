//! Hierarchical monotonic-clock watchdog (CG-4).
//!
//! Operates strictly on a monotonic clock (`CLOCK_MONOTONIC` / `std::time::Instant`)
//! with zero SQLite I/O in the control path:
//! - `10 ms`  (`TICK_SUPERVISION_NS`): tick supervision warning
//! - `500 ms` (`ACTIVE_STOP_ESCALATION_NS`): escalation to `EStopState::ActiveStop`
//! - `2 s`    (`CERTIFIED_DEENERGIZE_NS`): certified escalation to `EStopState::DeEnergized`

use crate::hardware::decode_strict_ed25519_sig_hex;
use arkhe_kernel::kill_switch_model::EStopEvent;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};
use thiserror::Error;

/// 10 ms tick supervision threshold (nanoseconds).
pub const TICK_SUPERVISION_NS: u64 = 10_000_000;
/// 500 ms active-stop escalation threshold (nanoseconds).
pub const ACTIVE_STOP_ESCALATION_NS: u64 = 500_000_000;
/// 2 s certified de-energization threshold (nanoseconds).
pub const CERTIFIED_DEENERGIZE_NS: u64 = 2_000_000_000;
/// Identificador canônico do beacon de contenção física `LEASH`.
pub const DEFAULT_LEASH_BEACON_ID: &str = "LEASH";
/// Separador de domínio BLAKE3 para quadros assinados do beacon `LEASH`.
pub const LEASH_BEACON_DOMAIN: &[u8] = b"ARKHE:LEASH_BEACON:v1\0";
/// TTL padrão do beacon `LEASH` em nanossegundos (5 s).
pub const DEFAULT_LEASH_TTL_NS: u64 = 5_000_000_000;
/// Limite superior de TTL aceito para um quadro do beacon `LEASH` (60 s).
pub const MAX_LEASH_TTL_NS: u64 = 60_000_000_000;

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

/// Estado monotônico do beacon de contenção física `LEASH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LeashBeaconState {
    /// Beacon `LEASH` não configurado (modo retrocompatível).
    Unconfigured,
    /// Beacon `LEASH` ativo dentro da janela monotônica de TTL.
    Armed,
    /// Beacon `LEASH` ausente ou expirado (exige `SafeTorqueOff` imediato).
    Expired,
    /// Beacon `LEASH` revogado explicitamente (travado até reset por quórum `3/5`).
    Revoked,
    /// Regressão de relógio monotônico detectada na supervisão do `LEASH` (fail-closed).
    ClockFault,
}

/// Configuração fail-closed do supervisor de beacon `LEASH`.
#[derive(Debug, Clone)]
pub struct LeashBeaconConfig {
    pub expected_beacon_id: String,
    pub verifying_key: VerifyingKey,
    pub max_ttl_ns: u64,
    pub require_initial_beacon: bool,
}

impl LeashBeaconConfig {
    /// Cria configuração padrão (`beacon_id = "LEASH"`, `max_ttl_ns = 5 s`, fail-closed inicial).
    pub fn new(verifying_key: VerifyingKey) -> Self {
        Self {
            expected_beacon_id: DEFAULT_LEASH_BEACON_ID.to_string(),
            verifying_key,
            max_ttl_ns: DEFAULT_LEASH_TTL_NS,
            require_initial_beacon: true,
        }
    }

    /// Cria configuração validando limites estritos de TTL (`0 < max_ttl_ns <= MAX_LEASH_TTL_NS`).
    pub fn try_new(
        expected_beacon_id: impl Into<String>,
        verifying_key: VerifyingKey,
        max_ttl_ns: u64,
        require_initial_beacon: bool,
    ) -> Result<Self, LeashBeaconError> {
        let expected_beacon_id = expected_beacon_id.into();
        if expected_beacon_id.trim().is_empty() {
            return Err(LeashBeaconError::InvalidBeaconId(expected_beacon_id));
        }
        if max_ttl_ns == 0 || max_ttl_ns > MAX_LEASH_TTL_NS {
            return Err(LeashBeaconError::InvalidTtl {
                ttl_ns: max_ttl_ns,
                max_ttl_ns: MAX_LEASH_TTL_NS,
            });
        }
        Ok(Self {
            expected_beacon_id,
            verifying_key,
            max_ttl_ns,
            require_initial_beacon,
        })
    }
}

/// Quadro assinado em Ed25519 emitido pelo transmissor do beacon `LEASH`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeashBeaconFrame {
    pub beacon_id: String,
    pub epoch: u64,
    pub seq: u64,
    pub ttl_ns: u64,
    pub revoke: bool,
    pub signature_hex: String,
}

/// Erros fail-closed na validação de quadros e estado do beacon `LEASH`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LeashBeaconError {
    #[error("identificador de beacon LEASH inválido: '{0}'")]
    InvalidBeaconId(String),
    #[error(
        "TTL do beacon LEASH fora do envelope permitido: {ttl_ns} ns (máximo {max_ttl_ns} ns)"
    )]
    InvalidTtl { ttl_ns: u64, max_ttl_ns: u64 },
    #[error("replay ou regressão monotônica do beacon LEASH: recebido ({epoch}, {seq}), último ({last_epoch}, {last_seq})")]
    ReplayOrRegression {
        epoch: u64,
        seq: u64,
        last_epoch: u64,
        last_seq: u64,
    },
    #[error("assinatura Ed25519 inválida no quadro do beacon LEASH")]
    InvalidSignature,
    #[error("regressão do relógio monotônico detectada ao processar beacon LEASH")]
    MonotonicClockRegression,
    #[error("beacon LEASH revogado; re-arme exige época superior autorizada por quórum 3/5")]
    LeashRevoked,
    #[error("beacon LEASH não configurado neste watchdog")]
    NotConfigured,
}

/// Calcula o digest BLAKE3 canônico com separador de domínio para um quadro `LEASH`.
pub fn canonical_leash_beacon_digest(
    beacon_id: &str,
    epoch: u64,
    seq: u64,
    ttl_ns: u64,
    revoke: bool,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(LEASH_BEACON_DOMAIN);
    hasher.update(&(beacon_id.len() as u64).to_le_bytes());
    hasher.update(beacon_id.as_bytes());
    hasher.update(&epoch.to_le_bytes());
    hasher.update(&seq.to_le_bytes());
    hasher.update(&ttl_ns.to_le_bytes());
    hasher.update(&[u8::from(revoke)]);
    *hasher.finalize().as_bytes()
}

/// Assina um quadro do beacon `LEASH` com Ed25519 sobre o digest canônico.
pub fn sign_leash_beacon(
    beacon_id: impl Into<String>,
    epoch: u64,
    seq: u64,
    ttl_ns: u64,
    revoke: bool,
    signing_key: &SigningKey,
) -> LeashBeaconFrame {
    let beacon_id = beacon_id.into();
    let digest = canonical_leash_beacon_digest(&beacon_id, epoch, seq, ttl_ns, revoke);
    let sig = signing_key.sign(&digest);
    LeashBeaconFrame {
        beacon_id,
        epoch,
        seq,
        ttl_ns,
        revoke,
        signature_hex: hex::encode(sig.to_bytes()),
    }
}

/// Supervisor determinístico do beacon `LEASH` em clock monotônico (zero I/O de disco/rede).
#[derive(Debug, Clone)]
pub struct LeashBeaconWatchdog {
    config: LeashBeaconConfig,
    state: LeashBeaconState,
    last_epoch: u64,
    last_seq: u64,
    deadline_ns: Option<u64>,
    last_observed_ns: u64,
    frames_accepted: u64,
}

impl LeashBeaconWatchdog {
    /// Inicializa o supervisor `LEASH` no instante monotônico `initial_now_ns`.
    pub fn new(initial_now_ns: u64, config: LeashBeaconConfig) -> Self {
        let (state, deadline_ns) = if config.require_initial_beacon {
            (LeashBeaconState::Expired, None)
        } else {
            (
                LeashBeaconState::Armed,
                Some(initial_now_ns.saturating_add(config.max_ttl_ns)),
            )
        };
        Self {
            config,
            state,
            last_epoch: 0,
            last_seq: 0,
            deadline_ns,
            last_observed_ns: initial_now_ns,
            frames_accepted: 0,
        }
    }

    pub fn state(&self) -> LeashBeaconState {
        self.state
    }

    pub fn last_epoch(&self) -> u64 {
        self.last_epoch
    }

    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    pub fn frames_accepted(&self) -> u64 {
        self.frames_accepted
    }

    pub fn deadline_ns(&self) -> Option<u64> {
        self.deadline_ns
    }

    /// Processa um quadro assinado do beacon `LEASH` em modo fail-closed.
    pub fn record_beacon(
        &mut self,
        now_ns: u64,
        frame: &LeashBeaconFrame,
    ) -> Result<LeashBeaconState, LeashBeaconError> {
        if now_ns < self.last_observed_ns {
            self.state = LeashBeaconState::ClockFault;
            self.deadline_ns = None;
            return Err(LeashBeaconError::MonotonicClockRegression);
        }
        if frame.beacon_id != self.config.expected_beacon_id {
            return Err(LeashBeaconError::InvalidBeaconId(frame.beacon_id.clone()));
        }
        let digest = canonical_leash_beacon_digest(
            &frame.beacon_id,
            frame.epoch,
            frame.seq,
            frame.ttl_ns,
            frame.revoke,
        );
        let sig_bytes = decode_strict_ed25519_sig_hex(&frame.signature_hex)
            .map_err(|_| LeashBeaconError::InvalidSignature)?;
        let sig = Signature::from_bytes(&sig_bytes);
        self.config
            .verifying_key
            .verify_strict(&digest, &sig)
            .map_err(|_| LeashBeaconError::InvalidSignature)?;

        if (frame.epoch, frame.seq) <= (self.last_epoch, self.last_seq) {
            return Err(LeashBeaconError::ReplayOrRegression {
                epoch: frame.epoch,
                seq: frame.seq,
                last_epoch: self.last_epoch,
                last_seq: self.last_seq,
            });
        }

        if frame.revoke {
            self.last_observed_ns = now_ns;
            self.last_epoch = frame.epoch;
            self.last_seq = frame.seq;
            self.deadline_ns = None;
            self.state = LeashBeaconState::Revoked;
            self.frames_accepted = self.frames_accepted.saturating_add(1);
            return Ok(LeashBeaconState::Revoked);
        }

        if self.state == LeashBeaconState::Revoked {
            return Err(LeashBeaconError::LeashRevoked);
        }
        if self.state == LeashBeaconState::ClockFault {
            return Err(LeashBeaconError::MonotonicClockRegression);
        }

        if frame.ttl_ns == 0 || frame.ttl_ns > self.config.max_ttl_ns {
            return Err(LeashBeaconError::InvalidTtl {
                ttl_ns: frame.ttl_ns,
                max_ttl_ns: self.config.max_ttl_ns,
            });
        }

        self.last_observed_ns = now_ns;
        self.last_epoch = frame.epoch;
        self.last_seq = frame.seq;
        self.deadline_ns = Some(now_ns.saturating_add(frame.ttl_ns));
        self.state = LeashBeaconState::Armed;
        self.frames_accepted = self.frames_accepted.saturating_add(1);
        Ok(LeashBeaconState::Armed)
    }

    /// Projeta o estado monotônico do beacon `LEASH` no instante `now_ns` sem mutar o estado em cache.
    pub fn state_at(&self, now_ns: u64) -> LeashBeaconState {
        if now_ns < self.last_observed_ns {
            return LeashBeaconState::ClockFault;
        }
        if matches!(
            self.state,
            LeashBeaconState::Revoked | LeashBeaconState::ClockFault
        ) {
            return self.state;
        }
        match self.deadline_ns {
            Some(deadline) if now_ns < deadline => LeashBeaconState::Armed,
            _ => LeashBeaconState::Expired,
        }
    }

    /// Avalia o estado monotônico do beacon `LEASH` em `now_ns` sem mutar o supervisor
    /// (alias de `state_at` para leitura pura em caminhos de inspeção).
    pub fn evaluate_at(&self, now_ns: u64) -> LeashBeaconState {
        self.state_at(now_ns)
    }

    /// Avalia o estado monotônico atual do beacon `LEASH` em `now_ns`.
    pub fn evaluate(&mut self, now_ns: u64) -> LeashBeaconState {
        if now_ns < self.last_observed_ns {
            self.state = LeashBeaconState::ClockFault;
            self.deadline_ns = None;
            return LeashBeaconState::ClockFault;
        }
        self.last_observed_ns = now_ns;
        if matches!(
            self.state,
            LeashBeaconState::Revoked | LeashBeaconState::ClockFault
        ) {
            return self.state;
        }
        match self.deadline_ns {
            Some(deadline) if now_ns < deadline => {
                self.state = LeashBeaconState::Armed;
            }
            _ => {
                self.state = LeashBeaconState::Expired;
            }
        }
        self.state
    }

    /// Re-arma o beacon `LEASH` após revogação ou expiração mediante época estritamente superior
    /// autorizada pelo quórum físico `3/5`.
    pub fn reset_with_quorum_epoch(
        &mut self,
        now_ns: u64,
        quorum_epoch: u64,
        initial_ttl_ns: u64,
    ) -> Result<(), LeashBeaconError> {
        if now_ns < self.last_observed_ns {
            self.state = LeashBeaconState::ClockFault;
            self.deadline_ns = None;
            return Err(LeashBeaconError::MonotonicClockRegression);
        }
        if quorum_epoch <= self.last_epoch {
            return Err(LeashBeaconError::ReplayOrRegression {
                epoch: quorum_epoch,
                seq: 0,
                last_epoch: self.last_epoch,
                last_seq: self.last_seq,
            });
        }
        if initial_ttl_ns == 0 || initial_ttl_ns > self.config.max_ttl_ns {
            return Err(LeashBeaconError::InvalidTtl {
                ttl_ns: initial_ttl_ns,
                max_ttl_ns: self.config.max_ttl_ns,
            });
        }
        self.last_observed_ns = now_ns;
        self.last_epoch = quorum_epoch;
        self.last_seq = 0;
        self.deadline_ns = Some(now_ns.saturating_add(initial_ttl_ns));
        self.state = LeashBeaconState::Armed;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchdogEvaluation {
    pub elapsed_ns: u64,
    pub level: WatchdogLevel,
    pub recommended_event: Option<EStopEvent>,
    pub leash_state: LeashBeaconState,
}

#[derive(Debug, Clone)]
pub struct HierarchicalWatchdog {
    thresholds: WatchdogThresholds,
    last_heartbeat_ns: u64,
    last_observed_ns: u64,
    last_seq: u64,
    tick_warnings: u64,
    leash: Option<LeashBeaconWatchdog>,
}

impl HierarchicalWatchdog {
    pub fn new(initial_now_ns: u64, thresholds: WatchdogThresholds) -> Self {
        Self {
            thresholds,
            last_heartbeat_ns: initial_now_ns,
            last_observed_ns: initial_now_ns,
            last_seq: 0,
            tick_warnings: 0,
            leash: None,
        }
    }

    /// Embute o supervisor de beacon `LEASH` diretamente no watchdog hierárquico.
    pub fn with_leash_beacon(mut self, initial_now_ns: u64, config: LeashBeaconConfig) -> Self {
        self.attach_leash_beacon(initial_now_ns, config);
        self
    }

    /// Anexa ou substitui o supervisor de beacon `LEASH` no watchdog em execução.
    pub fn attach_leash_beacon(&mut self, initial_now_ns: u64, config: LeashBeaconConfig) {
        self.leash = Some(LeashBeaconWatchdog::new(initial_now_ns, config));
    }

    /// Processa um quadro assinado do beacon `LEASH` embutido.
    pub fn record_leash_beacon(
        &mut self,
        now_ns: u64,
        frame: &LeashBeaconFrame,
    ) -> Result<LeashBeaconState, LeashBeaconError> {
        let Some(ref mut leash) = self.leash else {
            return Err(LeashBeaconError::NotConfigured);
        };
        leash.record_beacon(now_ns, frame)
    }

    /// Re-arma o beacon `LEASH` embutido após autorização de época pelo quórum `3/5`.
    pub fn reset_leash_with_quorum(
        &mut self,
        now_ns: u64,
        quorum_epoch: u64,
        initial_ttl_ns: u64,
    ) -> Result<(), LeashBeaconError> {
        let Some(ref mut leash) = self.leash else {
            return Err(LeashBeaconError::NotConfigured);
        };
        leash.reset_with_quorum_epoch(now_ns, quorum_epoch, initial_ttl_ns)
    }

    /// Retorna o estado em cache do beacon `LEASH` embutido.
    pub fn leash_state(&self) -> LeashBeaconState {
        self.leash
            .as_ref()
            .map(LeashBeaconWatchdog::state)
            .unwrap_or(LeashBeaconState::Unconfigured)
    }

    /// Avalia imediatamente o estado monotônico do beacon `LEASH` em `now_ns`,
    /// atualizando o estado interno sem aguardar o próximo tick periódico do watchdog.
    pub fn evaluate_leash(&mut self, now_ns: u64) -> LeashBeaconState {
        match self.leash.as_mut() {
            Some(leash) => leash.evaluate(now_ns),
            None => LeashBeaconState::Unconfigured,
        }
    }

    /// Consulta o estado monotônico efetivo do beacon `LEASH` em `now_ns` sem mutar o watchdog.
    pub fn leash_state_at(&self, now_ns: u64) -> LeashBeaconState {
        match self.leash.as_ref() {
            Some(leash) => leash.state_at(now_ns),
            None => LeashBeaconState::Unconfigured,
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

    /// Evaluate elapsed time since the last heartbeat against the 10 ms / 500 ms / 2 s hierarchy
    /// and, when configured, enforce fail-closed `LEASH` beacon liveness.
    pub fn evaluate(&mut self, now_ns: u64) -> WatchdogEvaluation {
        let leash_state = self.evaluate_leash(now_ns);

        if now_ns < self.last_observed_ns
            || now_ns < self.last_heartbeat_ns
            || leash_state == LeashBeaconState::ClockFault
        {
            return WatchdogEvaluation {
                elapsed_ns: 0,
                level: WatchdogLevel::ClockFault,
                recommended_event: Some(EStopEvent::TelemetryCorrupted),
                leash_state,
            };
        }
        self.last_observed_ns = now_ns;
        let elapsed_ns = now_ns - self.last_heartbeat_ns;

        if matches!(
            leash_state,
            LeashBeaconState::Expired | LeashBeaconState::Revoked
        ) {
            return WatchdogEvaluation {
                elapsed_ns,
                level: WatchdogLevel::CertifiedDeEnergized,
                recommended_event: Some(EStopEvent::WatchdogTimeout2s),
                leash_state,
            };
        }

        if elapsed_ns >= self.thresholds.de_energize_ns {
            WatchdogEvaluation {
                elapsed_ns,
                level: WatchdogLevel::CertifiedDeEnergized,
                recommended_event: Some(EStopEvent::WatchdogTimeout2s),
                leash_state,
            }
        } else if elapsed_ns >= self.thresholds.active_stop_ns {
            WatchdogEvaluation {
                elapsed_ns,
                level: WatchdogLevel::ActiveStopEscalated,
                recommended_event: Some(EStopEvent::HeartbeatTimeout500ms),
                leash_state,
            }
        } else if elapsed_ns >= self.thresholds.tick_warning_ns {
            self.tick_warnings = self.tick_warnings.saturating_add(1);
            WatchdogEvaluation {
                elapsed_ns,
                level: WatchdogLevel::TickWarning,
                recommended_event: Some(EStopEvent::HeartbeatTickWarning),
                leash_state,
            }
        } else {
            WatchdogEvaluation {
                elapsed_ns,
                level: WatchdogLevel::Healthy,
                recommended_event: None,
                leash_state,
            }
        }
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
        assert_eq!(eval.leash_state, LeashBeaconState::Unconfigured);
    }

    #[test]
    fn leash_beacon_fails_closed_until_armed_and_escalates_to_de_energized_on_expiry() {
        let clock = MockMonotonicClock::new(1_000_000_000);
        let leash_sk = SigningKey::from_bytes(&[0x5Au8; 32]);
        let config = LeashBeaconConfig::try_new(
            DEFAULT_LEASH_BEACON_ID,
            leash_sk.verifying_key(),
            1_000_000_000, // 1 s max TTL
            true,
        )
        .expect("configuração LEASH válida");
        let mut wd = HierarchicalWatchdog::new(clock.now_ns(), WatchdogThresholds::default())
            .with_leash_beacon(clock.now_ns(), config);

        // Sem beacon inicial, falha fechado imediatamente para CertifiedDeEnergized.
        let initial = wd.evaluate(clock.now_ns());
        assert_eq!(initial.leash_state, LeashBeaconState::Expired);
        assert_eq!(initial.level, WatchdogLevel::CertifiedDeEnergized);
        assert_eq!(
            initial.recommended_event,
            Some(EStopEvent::WatchdogTimeout2s)
        );

        // Quadro com assinatura adulterada é rejeitado.
        let mut bad_frame = sign_leash_beacon("LEASH", 1, 1, 500_000_000, false, &leash_sk);
        bad_frame.ttl_ns = 400_000_000;
        assert_eq!(
            wd.record_leash_beacon(clock.now_ns(), &bad_frame),
            Err(LeashBeaconError::InvalidSignature)
        );

        // Quadro com TTL acima do máximo é rejeitado.
        let oversized_ttl = sign_leash_beacon("LEASH", 1, 1, 2_000_000_000, false, &leash_sk);
        assert_eq!(
            wd.record_leash_beacon(clock.now_ns(), &oversized_ttl),
            Err(LeashBeaconError::InvalidTtl {
                ttl_ns: 2_000_000_000,
                max_ttl_ns: 1_000_000_000,
            })
        );

        // Quadro LEASH válido arma o watchdog.
        let valid_frame = sign_leash_beacon("LEASH", 1, 1, 500_000_000, false, &leash_sk);
        assert_eq!(
            wd.record_leash_beacon(clock.now_ns(), &valid_frame),
            Ok(LeashBeaconState::Armed)
        );

        // Replay de (epoch=1, seq=1) falha fechado.
        assert_eq!(
            wd.record_leash_beacon(clock.now_ns(), &valid_frame),
            Err(LeashBeaconError::ReplayOrRegression {
                epoch: 1,
                seq: 1,
                last_epoch: 1,
                last_seq: 1,
            })
        );

        // Dentro do TTL do LEASH (e com heartbeat fresco), watchdog permanece Healthy.
        clock.advance_ms(4);
        let healthy = wd.evaluate(clock.now_ns());
        assert_eq!(healthy.leash_state, LeashBeaconState::Armed);
        assert_eq!(healthy.level, WatchdogLevel::Healthy);
        assert_eq!(healthy.recommended_event, None);

        // Mesmo com heartbeat local fresco, expiração do LEASH (500 ms) dispara CertifiedDeEnergized.
        clock.advance_ms(500);
        wd.record_heartbeat(clock.now_ns(), 2).unwrap();
        let expired = wd.evaluate(clock.now_ns());
        assert_eq!(expired.leash_state, LeashBeaconState::Expired);
        assert_eq!(expired.level, WatchdogLevel::CertifiedDeEnergized);
        assert_eq!(
            expired.recommended_event,
            Some(EStopEvent::WatchdogTimeout2s)
        );
    }

    #[test]
    fn leash_beacon_revocation_is_sticky_until_quorum_epoch_reset() {
        let clock = MockMonotonicClock::new(2_000_000_000);
        let leash_sk = SigningKey::from_bytes(&[0xA5u8; 32]);
        let config = LeashBeaconConfig::new(leash_sk.verifying_key());
        let mut wd = HierarchicalWatchdog::new(clock.now_ns(), WatchdogThresholds::default())
            .with_leash_beacon(clock.now_ns(), config);

        let arm = sign_leash_beacon("LEASH", 1, 1, 2_000_000_000, false, &leash_sk);
        assert_eq!(
            wd.record_leash_beacon(clock.now_ns(), &arm),
            Ok(LeashBeaconState::Armed)
        );

        // Revogação explícita trava o beacon em Revoked.
        let revoke = sign_leash_beacon("LEASH", 1, 2, 0, true, &leash_sk);
        assert_eq!(
            wd.record_leash_beacon(clock.now_ns(), &revoke),
            Ok(LeashBeaconState::Revoked)
        );
        let eval = wd.evaluate(clock.now_ns());
        assert_eq!(eval.leash_state, LeashBeaconState::Revoked);
        assert_eq!(eval.level, WatchdogLevel::CertifiedDeEnergized);

        // Novo quadro normal não pode desarmar uma revogação sem reset de época por quórum 3/5.
        let attempt_rearm = sign_leash_beacon("LEASH", 1, 3, 2_000_000_000, false, &leash_sk);
        assert_eq!(
            wd.record_leash_beacon(clock.now_ns(), &attempt_rearm),
            Err(LeashBeaconError::LeashRevoked)
        );

        // Reset com época <= 1 falha fechado; época 2 re-arma o beacon.
        assert!(wd
            .reset_leash_with_quorum(clock.now_ns(), 1, 2_000_000_000)
            .is_err());
        wd.reset_leash_with_quorum(clock.now_ns(), 2, 2_000_000_000)
            .expect("reset de época de quórum deve re-armar o LEASH");
        assert_eq!(wd.leash_state(), LeashBeaconState::Armed);
    }
}
