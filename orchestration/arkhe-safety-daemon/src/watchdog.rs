//! Hierarchical monotonic-clock watchdog (CG-4).
//!
//! Operates strictly on a monotonic clock (`CLOCK_MONOTONIC` / `std::time::Instant`)
//! with zero SQLite I/O in the control path:
//! - `10 ms`  (`TICK_SUPERVISION_NS`): tick supervision warning
//! - `500 ms` (`ACTIVE_STOP_ESCALATION_NS`): escalation to `EStopState::ActiveStop`
//! - `2 s`    (`CERTIFIED_DEENERGIZE_NS`): certified escalation to `EStopState::DeEnergized`

use crate::hardware::decode_strict_ed25519_sig_hex;
use arkhe_gate::WatchdogStage;
use arkhe_kernel::kill_switch_model::{
    decide_estop_transition, EStopEvent, EStopState, EStopTransitionOutcome, SafetyCallerRole,
};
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

    /// Pré-valida (sem mutar estado) se o re-arme do beacon `LEASH` com `quorum_epoch` e
    /// `initial_ttl_ns` é admissível no instante monotônico `now_ns`.
    pub fn validate_reset_with_quorum_epoch(
        &self,
        now_ns: u64,
        quorum_epoch: u64,
        initial_ttl_ns: u64,
    ) -> Result<(), LeashBeaconError> {
        if now_ns < self.last_observed_ns {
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
        Ok(())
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

    /// Pré-valida (sem mutar estado) se o re-arme do beacon `LEASH` embutido com `quorum_epoch`
    /// e `initial_ttl_ns` é admissível em `now_ns`.
    pub fn validate_leash_quorum_reset(
        &self,
        now_ns: u64,
        quorum_epoch: u64,
        initial_ttl_ns: u64,
    ) -> Result<(), LeashBeaconError> {
        let Some(ref leash) = self.leash else {
            return Err(LeashBeaconError::NotConfigured);
        };
        leash.validate_reset_with_quorum_epoch(now_ns, quorum_epoch, initial_ttl_ns)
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

    /// Embute a supervisão fail-closed do beacon `LEASH` no watchdog monotônico subjacente.
    pub fn attach_leash_beacon(&mut self, now_ns: u64, config: LeashBeaconConfig) {
        self.watchdog.attach_leash_beacon(now_ns, config);
    }

    /// Processa um quadro assinado do beacon `LEASH` e escala monotonicamente sob revogação
    /// ou regressão de relógio monotônico (`ClockFault`).
    pub fn record_leash_beacon(
        &mut self,
        now_ns: u64,
        frame: &LeashBeaconFrame,
    ) -> Result<LeashBeaconState, LeashBeaconError> {
        match self.watchdog.record_leash_beacon(now_ns, frame) {
            Ok(state) => {
                if state == LeashBeaconState::Revoked {
                    self.escalate_level(WatchdogLevel::CertifiedDeEnergized);
                    self.escalate_stage(WatchdogStage::DeEnergized);
                    self.apply_estop_event(EStopEvent::WatchdogTimeout2s);
                }
                Ok(state)
            }
            Err(err) => {
                if err == LeashBeaconError::MonotonicClockRegression
                    || self.watchdog.leash_state() == LeashBeaconState::ClockFault
                {
                    self.escalate_level(WatchdogLevel::ClockFault);
                    self.escalate_stage(WatchdogStage::ActiveStop);
                    self.apply_estop_event(EStopEvent::TelemetryCorrupted);
                }
                Err(err)
            }
        }
    }

    /// Consulta o estado em cache do beacon `LEASH` embutido no watchdog.
    pub fn leash_state(&self) -> LeashBeaconState {
        self.watchdog.leash_state()
    }

    /// Consulta o estado monotônico efetivo do beacon `LEASH` em `now_ns` sem mutar o árbitro.
    pub fn leash_state_at(&self, now_ns: u64) -> LeashBeaconState {
        self.watchdog.leash_state_at(now_ns)
    }

    /// Avalia imediatamente o estado monotônico do beacon `LEASH` em `now_ns` e escala
    /// monotonicamente nível/estágio/E-stop sob falha.
    /// Retorna `(leash_state, transitioned)` onde `transitioned` indica mudança em `stage` ou
    /// `safety_state`.
    pub fn evaluate_and_escalate_leash(&mut self, now_ns: u64) -> (LeashBeaconState, bool) {
        let leash_state = self.watchdog.evaluate_leash(now_ns);
        let prev_stage = self.stage;
        let prev_state = self.safety_state;
        match leash_state {
            LeashBeaconState::ClockFault => {
                self.escalate_level(WatchdogLevel::ClockFault);
                self.escalate_stage(WatchdogStage::ActiveStop);
                self.apply_estop_event(EStopEvent::TelemetryCorrupted);
            }
            LeashBeaconState::Revoked | LeashBeaconState::Expired => {
                self.escalate_level(WatchdogLevel::CertifiedDeEnergized);
                self.escalate_stage(WatchdogStage::DeEnergized);
                self.apply_estop_event(EStopEvent::WatchdogTimeout2s);
            }
            LeashBeaconState::Unconfigured | LeashBeaconState::Armed => {}
        }
        let transitioned = self.stage != prev_stage || self.safety_state != prev_state;
        (leash_state, transitioned)
    }

    /// Pré-valida (sem mutar estado) se o re-arme do beacon `LEASH` embutido com `epoch` e
    /// `initial_ttl_ns` é admissível em `now_ns`.
    pub fn validate_leash_quorum_reset(
        &self,
        now_ns: u64,
        epoch: u64,
        initial_ttl_ns: u64,
    ) -> Result<(), LeashBeaconError> {
        self.watchdog
            .validate_leash_quorum_reset(now_ns, epoch, initial_ttl_ns)
    }

    /// Re-arma o beacon `LEASH` embutido após verificação de quórum físico `3/5`.
    pub fn reset_leash_with_quorum(
        &mut self,
        now_ns: u64,
        epoch: u64,
        initial_ttl_ns: u64,
    ) -> Result<(), LeashBeaconError> {
        self.watchdog
            .reset_leash_with_quorum(now_ns, epoch, initial_ttl_ns)
    }

    /// Retorna `true` quando o beacon `LEASH` está não configurado ou armado em `now_ns`.
    #[inline]
    pub fn is_leash_healthy_at(&self, now_ns: u64) -> bool {
        matches!(
            self.watchdog.leash_state_at(now_ns),
            LeashBeaconState::Unconfigured | LeashBeaconState::Armed
        )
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
            && self.is_leash_healthy_at(now_ns)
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
                    || !ext_fresh
                    || !self.is_leash_healthy_at(now_ns);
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
        } else if eval.level == WatchdogLevel::CertifiedDeEnergized {
            WatchdogStage::DeEnergized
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
    ///
    /// Falha fechado quando um beacon `LEASH` configurado não está saudável (`Armed`) em `now_ns`.
    pub fn operator_reset(
        &mut self,
        caller: SafetyCallerRole,
        now_ns: u64,
    ) -> EStopTransitionOutcome {
        let outcome =
            decide_estop_transition(self.safety_state, EStopEvent::OperatorReset { caller });
        if let EStopTransitionOutcome::Transitioned { next, .. } = outcome {
            let _ = self.evaluate_and_escalate_leash(now_ns);
            if !self.is_leash_healthy_at(now_ns) {
                return EStopTransitionOutcome::RejectedInvalidTransition {
                    current: self.safety_state,
                };
            }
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
