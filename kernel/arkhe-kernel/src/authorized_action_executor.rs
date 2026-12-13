//! Executor híbrido de ações autorizadas (`AuthorizedActionExecutor`) para laços de controle
//! de atuadores em tempo real.
//!
//! Ordem normativa obrigatória:
//! `fail-closed watchdog/kill switch -> safety -> token -> nonce -> dispatch`.
//!
//! Integra-se diretamente ao kill switch global fail-closed de `broker_sqlite`
//! (`InitialKillSwitchMode::Halted`, `AuthenticatedOperator`, `GlobalKillSwitchState`)
//! e ao modelo formal `kill_switch_model::evaluate_kill_switch`.
//!
//! Semântica explícita de durabilidade:
//! - O consumo de nonce ocorre atomicamente em tabela particionada em memória (64 shards),
//!   hidratada de `nonce_db_path` na inicialização.
//! - A persistência ocorre de forma assíncrona em thread dedicada com SQLite em modo
//!   `PRAGMA locking_mode=EXCLUSIVE`, `PRAGMA journal_mode=WAL` e `PRAGMA synchronous=NORMAL`,
//!   com checkpoint periódico controlado (`PASSIVE`) e `PRAGMA wal_checkpoint(TRUNCATE)` no
//!   encerramento controlado (`shutdown()` / `Drop`).
//! - Qualquer falha de saúde do `nonce_db`, corrupção de WAL, indisponibilidade do
//!   `authorization_store` ou engajamento do kill switch bloqueia imediatamente (fail-closed)
//!   com código `BLOCKED_*`, sem nunca retornar `APPROVED`.

pub use crate::broker_sqlite::{
    AuthenticatedOperator, GlobalKillSwitchState, InitialKillSwitchMode,
};
use crate::kill_switch_model::{evaluate_kill_switch, EStopState, ObservedKillSwitch};
use crate::{
    DEFAULT_SAFETY_IPC_TIMEOUT_MS, SAFETY_DAEMON_SOCKET_ENV, SAFETY_DAEMON_TIMEOUT_MS_ENV,
};
use arkhe_core::Digest32;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Separação de domínio BLAKE3 para o vínculo canônico `(proposal_hash, state_hash, nonce, context_id)`.
pub const AAE_BINDING_DOMAIN: &[u8] = b"AKG:AAE:BINDING:v1\0";

/// Separação de domínio BLAKE3 para o MAC criptográfico simétrico legado do token de autorização.
pub const AAE_TOKEN_MAC_DOMAIN: &[u8] = b"AKG:AAE:TOKEN-MAC:v1\0";

/// Separação de domínio BLAKE3 para o digest canônico assinado via Ed25519
/// sobre `(proposal_hash, state_hash, nonce, context_id, expires_at_ns)`.
pub const AAE_TOKEN_SIGNING_DOMAIN: &[u8] = b"AKG:AAE:TOKEN-ED25519:v1\0";

/// Limite rígido padrão de torque imposto pela `SafetyLayer` pré-token (50%).
pub const DEFAULT_MAX_TORQUE_RATIO: f64 = 0.50;

/// Número de shards independentes na tabela concorrente de nonces em memória.
const NONCE_SHARDS: usize = 64;

/// Lote máximo de registros de nonce gravados por transação WAL.
const WAL_MAX_BATCH: usize = 256;

/// Estado atômico espelhado do kill switch global.
const KS_DISENGAGED: u8 = 0;
const KS_ENGAGED: u8 = 1;
const KS_UNAVAILABLE: u8 = 2;

/// Códigos normativos de bloqueio retornados pelo `AuthorizedActionExecutor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BlockedCode {
    BlockedSafetyViolation,
    BlockedInvalidToken,
    BlockedStateMutated,
    BlockedReplayNonce,
    BlockedKillSwitch,
    BlockedDependencyUnavailable,
    BlockedDispatchFailed,
}

impl BlockedCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BlockedSafetyViolation => "BLOCKED_SAFETY_VIOLATION",
            Self::BlockedInvalidToken => "BLOCKED_INVALID_TOKEN",
            Self::BlockedStateMutated => "BLOCKED_STATE_MUTATED",
            Self::BlockedReplayNonce => "BLOCKED_REPLAY_NONCE",
            Self::BlockedKillSwitch => "BLOCKED_KILL_SWITCH",
            Self::BlockedDependencyUnavailable => "BLOCKED_DEPENDENCY_UNAVAILABLE",
            Self::BlockedDispatchFailed => "BLOCKED_DISPATCH_FAILED",
        }
    }
}

impl fmt::Display for BlockedCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Proposta de comando de atuador enviada pelo controlador.
#[derive(Debug, Clone, PartialEq)]
pub struct ActionProposal {
    pub actuator_id: String,
    pub proposal_hash: Digest32,
    pub nonce: Digest32,
    pub context_id: Digest32,
    /// Razão de torque solicitada no intervalo `[0.0, 1.0]` (1.0 = 100%).
    pub requested_torque_ratio: f64,
    /// Torque físico solicitado em Nm.
    pub requested_torque_nm: f64,
    /// Velocidade angular solicitada em rad/s.
    pub requested_velocity_rad_s: f64,
    /// Posição alvo solicitada em rad.
    pub requested_position_rad: f64,
    /// Assinatura Ed25519 hexadecimal opcional para validação secundária no `arkhe-safety-daemon`.
    pub safety_token_hex: Option<String>,
    pub payload: Vec<u8>,
}

/// Comando validado e limitado pela guarda de segurança pré-token.
#[derive(Debug, Clone, PartialEq)]
pub struct SafeActuatorCommand {
    pub actuator_id: String,
    pub proposal_hash: Digest32,
    pub nonce: Digest32,
    pub context_id: Digest32,
    pub requested_torque_ratio: f64,
    pub applied_torque_ratio: f64,
    pub torque_clamped: bool,
    pub applied_torque_nm: f64,
    pub applied_velocity_rad_s: f64,
    pub applied_position_rad: f64,
    pub velocity_clamped: bool,
    pub position_clamped: bool,
    pub payload: Vec<u8>,
}

/// Motivo de preempção sinalizado pela guarda de segurança fora do processo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafetyPreemptionReason {
    /// Falha de transporte, timeout, desconexão ou resposta malformada do `arkhe-safety-daemon`.
    IpcUnavailable(String),
    /// O `arkhe-safety-daemon` reportou estado de E-stop ou parada ativa/desenergização.
    SafetyDaemonEStop { state: EStopState, detail: String },
    /// Telemetria não finita (`NaN`/`Inf`) ou junta desconhecida com falha fechada.
    TelemetryCorrupted(String),
    /// Escalonamento do watchdog hierárquico fora do estado `Healthy`.
    WatchdogEscalation { level: String, detail: String },
}

/// Callback opcional acionado para preemptar atuadores via `BarrierSupervisor` em falhas de segurança.
pub type SafetyPreemptionHook = Arc<dyn Fn(SafetyPreemptionReason) + Send + Sync>;

/// Guarda de segurança física executada obrigatoriamente antes da validação criptográfica de token
/// (`safety -> token -> nonce -> dispatch`).
pub trait SafetyPlaneGuard: Send + Sync {
    /// Avalia e aplica clamps determinísticos de torque, velocidade e posição antes do token.
    fn evaluate(
        &self,
        proposal: &ActionProposal,
    ) -> Result<SafeActuatorCommand, (BlockedCode, String)>;
}

/// Camada de segurança física em processo executada antes da validação de token (AAE-4).
#[derive(Debug, Clone, Copy)]
pub struct SafetyLayer {
    max_torque_ratio: f64,
}

impl Default for SafetyLayer {
    fn default() -> Self {
        Self {
            max_torque_ratio: DEFAULT_MAX_TORQUE_RATIO,
        }
    }
}

impl SafetyLayer {
    /// Cria uma camada de segurança impondo teto rígido nunca superior a 50% (`0.50`).
    pub fn new(max_torque_ratio: f64) -> Self {
        let clamped = if max_torque_ratio.is_finite() && max_torque_ratio > 0.0 {
            max_torque_ratio.min(DEFAULT_MAX_TORQUE_RATIO)
        } else {
            DEFAULT_MAX_TORQUE_RATIO
        };
        Self {
            max_torque_ratio: clamped,
        }
    }

    pub fn max_torque_ratio(&self) -> f64 {
        self.max_torque_ratio
    }

    /// Aplica verificação de integridade física e teto rígido de torque antes do token.
    pub fn enforce(
        &self,
        proposal: &ActionProposal,
    ) -> Result<SafeActuatorCommand, (BlockedCode, String)> {
        if proposal.actuator_id.trim().is_empty() {
            return Err((
                BlockedCode::BlockedSafetyViolation,
                "identificador de atuador vazio".into(),
            ));
        }
        if !proposal.requested_torque_ratio.is_finite()
            || proposal.requested_torque_ratio < 0.0
            || !proposal.requested_torque_nm.is_finite()
            || !proposal.requested_velocity_rad_s.is_finite()
            || !proposal.requested_position_rad.is_finite()
        {
            return Err((
                BlockedCode::BlockedSafetyViolation,
                "razão de torque ou cinemática inválida/não finita".into(),
            ));
        }
        let torque_clamped = proposal.requested_torque_ratio > self.max_torque_ratio;
        let applied_torque_ratio = if torque_clamped {
            self.max_torque_ratio
        } else {
            proposal.requested_torque_ratio
        };
        let scale = if proposal.requested_torque_ratio > f64::EPSILON {
            applied_torque_ratio / proposal.requested_torque_ratio
        } else {
            1.0
        };
        Ok(SafeActuatorCommand {
            actuator_id: proposal.actuator_id.clone(),
            proposal_hash: proposal.proposal_hash,
            nonce: proposal.nonce,
            context_id: proposal.context_id,
            requested_torque_ratio: proposal.requested_torque_ratio,
            applied_torque_ratio,
            torque_clamped,
            applied_torque_nm: proposal.requested_torque_nm * scale,
            applied_velocity_rad_s: proposal.requested_velocity_rad_s,
            applied_position_rad: proposal.requested_position_rad,
            velocity_clamped: false,
            position_clamped: false,
            payload: proposal.payload.clone(),
        })
    }
}

impl SafetyPlaneGuard for SafetyLayer {
    fn evaluate(
        &self,
        proposal: &ActionProposal,
    ) -> Result<SafeActuatorCommand, (BlockedCode, String)> {
        self.enforce(proposal)
    }
}

/// Cliente IPC fail-closed sobre Unix domain socket (`SO_PEERCRED`) para delegar a guarda
/// pré-token ao processo independente `arkhe-safety-daemon` (`CG-2`, `CG-3`, `CG-5`, `CG-7`).
///
/// Qualquer timeout, desconexão, erro de socket ou resposta malformada falha fechado com
/// `BlockedCode::BlockedDependencyUnavailable` e dispara o hook de preempção, se configurado.
#[derive(Clone)]
pub struct UnixSocketSafetyPlaneGuard {
    socket_path: Option<PathBuf>,
    timeout: Duration,
    preemption_hook: Option<SafetyPreemptionHook>,
}

impl fmt::Debug for UnixSocketSafetyPlaneGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnixSocketSafetyPlaneGuard")
            .field("socket_path", &self.socket_path)
            .field("timeout", &self.timeout)
            .field("has_preemption_hook", &self.preemption_hook.is_some())
            .finish()
    }
}

impl UnixSocketSafetyPlaneGuard {
    /// Cria um cliente IPC apontando para o Unix domain socket do `arkhe-safety-daemon`.
    pub fn new(socket_path: PathBuf, timeout: Duration) -> Self {
        Self {
            socket_path: Some(socket_path),
            timeout,
            preemption_hook: None,
        }
    }

    /// Constrói um cliente sem socket configurado que sempre falha fechado (`BlockedDependencyUnavailable`).
    pub fn unconfigured() -> Self {
        Self {
            socket_path: None,
            timeout: Duration::from_millis(DEFAULT_SAFETY_IPC_TIMEOUT_MS),
            preemption_hook: None,
        }
    }

    /// Constrói o cliente a partir de `ARKHE_SAFETY_DAEMON_SOCKET` e
    /// `ARKHE_SAFETY_DAEMON_TIMEOUT_MS`. Quando a variável de socket não está
    /// configurada ou está vazia, retorna um cliente fail-closed.
    pub fn from_env() -> Self {
        let timeout_ms = std::env::var(SAFETY_DAEMON_TIMEOUT_MS_ENV)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&ms| ms > 0)
            .unwrap_or(DEFAULT_SAFETY_IPC_TIMEOUT_MS);
        let socket_path = std::env::var(SAFETY_DAEMON_SOCKET_ENV)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Self {
            socket_path,
            timeout: Duration::from_millis(timeout_ms),
            preemption_hook: None,
        }
    }

    /// Anexa um hook de preempção chamado em falhas de IPC, E-stop, corrupção de telemetria ou watchdog.
    pub fn with_preemption_hook(mut self, hook: SafetyPreemptionHook) -> Self {
        self.preemption_hook = Some(hook);
        self
    }

    pub fn socket_path(&self) -> Option<&PathBuf> {
        self.socket_path.as_ref()
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    fn notify_preemption(&self, reason: SafetyPreemptionReason) {
        if let Some(hook) = &self.preemption_hook {
            hook(reason);
        }
    }
}

#[derive(Serialize)]
struct IpcActuatorCommandRequest<'a> {
    command: &'static str,
    payload: IpcActuatorPayload<'a>,
}

#[derive(Serialize)]
struct IpcActuatorPayload<'a> {
    joint_id: &'a str,
    torque_nm: f64,
    velocity_rad_s: f64,
    position_rad: f64,
    payload_nonce: u64,
    auth_token_hex: Option<&'a str>,
}

#[derive(Deserialize)]
struct IpcActuatorCommandResponse {
    ok: bool,
    #[serde(default)]
    code: String,
    safety_state: EStopState,
    watchdog_level: String,
    #[serde(default)]
    clamps_active: bool,
    #[serde(default)]
    command_evaluation: Option<IpcCommandEvaluation>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
struct IpcCommandEvaluation {
    clamped: IpcClampedCommand,
    pre_token_clamp_applied: bool,
    token_verdict: String,
    released_to_wbc: bool,
    #[allow(dead_code)]
    applied_torque_nm: f64,
    safety_state: EStopState,
    fail_closed_triggered: bool,
}

#[derive(Deserialize)]
struct IpcClampedCommand {
    #[allow(dead_code)]
    joint_id: String,
    torque_nm: f64,
    velocity_rad_s: f64,
    position_rad: f64,
    torque_clamped: bool,
    velocity_clamped: bool,
    position_clamped: bool,
    telemetry_corrupted: bool,
}

impl SafetyPlaneGuard for UnixSocketSafetyPlaneGuard {
    fn evaluate(
        &self,
        proposal: &ActionProposal,
    ) -> Result<SafeActuatorCommand, (BlockedCode, String)> {
        if proposal.actuator_id.trim().is_empty() {
            return Err((
                BlockedCode::BlockedSafetyViolation,
                "identificador de atuador vazio".into(),
            ));
        }
        if !proposal.requested_torque_ratio.is_finite()
            || proposal.requested_torque_ratio < 0.0
            || !proposal.requested_torque_nm.is_finite()
            || !proposal.requested_velocity_rad_s.is_finite()
            || !proposal.requested_position_rad.is_finite()
        {
            let detail = "comando ou telemetria articular não finita (NaN/Inf)".to_string();
            self.notify_preemption(SafetyPreemptionReason::TelemetryCorrupted(detail.clone()));
            return Err((BlockedCode::BlockedSafetyViolation, detail));
        }

        #[cfg(not(unix))]
        {
            let detail = "Unix domain socket indisponível nesta plataforma".to_string();
            self.notify_preemption(SafetyPreemptionReason::IpcUnavailable(detail.clone()));
            return Err((BlockedCode::BlockedDependencyUnavailable, detail));
        }

        #[cfg(unix)]
        {
            use std::io::{BufRead, BufReader, Write};
            use std::os::unix::net::UnixStream;

            let Some(socket_path) = &self.socket_path else {
                let detail = "socket IPC do arkhe-safety-daemon não configurado".to_string();
                self.notify_preemption(SafetyPreemptionReason::IpcUnavailable(detail.clone()));
                return Err((BlockedCode::BlockedDependencyUnavailable, detail));
            };

            let mut nonce_bytes = [0u8; 8];
            nonce_bytes.copy_from_slice(&proposal.nonce.0[..8]);
            let payload_nonce = u64::from_le_bytes(nonce_bytes);

            let req = IpcActuatorCommandRequest {
                command: "actuator_command",
                payload: IpcActuatorPayload {
                    joint_id: &proposal.actuator_id,
                    torque_nm: proposal.requested_torque_nm,
                    velocity_rad_s: proposal.requested_velocity_rad_s,
                    position_rad: proposal.requested_position_rad,
                    payload_nonce,
                    auth_token_hex: proposal.safety_token_hex.as_deref(),
                },
            };
            let mut wire = serde_json::to_vec(&req).map_err(|e| {
                let detail = format!("falha ao serializar requisição IPC de segurança: {e}");
                self.notify_preemption(SafetyPreemptionReason::IpcUnavailable(detail.clone()));
                (BlockedCode::BlockedDependencyUnavailable, detail)
            })?;
            wire.push(b'\n');

            let mut stream = UnixStream::connect(socket_path).map_err(|e| {
                let detail = format!(
                    "falha ao conectar ao arkhe-safety-daemon em {}: {e}",
                    socket_path.display()
                );
                self.notify_preemption(SafetyPreemptionReason::IpcUnavailable(detail.clone()));
                (BlockedCode::BlockedDependencyUnavailable, detail)
            })?;
            stream.set_write_timeout(Some(self.timeout)).map_err(|e| {
                let detail = format!("falha ao configurar timeout de escrita IPC: {e}");
                self.notify_preemption(SafetyPreemptionReason::IpcUnavailable(detail.clone()));
                (BlockedCode::BlockedDependencyUnavailable, detail)
            })?;
            stream.set_read_timeout(Some(self.timeout)).map_err(|e| {
                let detail = format!("falha ao configurar timeout de leitura IPC: {e}");
                self.notify_preemption(SafetyPreemptionReason::IpcUnavailable(detail.clone()));
                (BlockedCode::BlockedDependencyUnavailable, detail)
            })?;

            stream.write_all(&wire).map_err(|e| {
                let detail = format!("falha ao enviar comando ao arkhe-safety-daemon: {e}");
                self.notify_preemption(SafetyPreemptionReason::IpcUnavailable(detail.clone()));
                (BlockedCode::BlockedDependencyUnavailable, detail)
            })?;
            stream.flush().map_err(|e| {
                let detail = format!("falha ao drenar socket do arkhe-safety-daemon: {e}");
                self.notify_preemption(SafetyPreemptionReason::IpcUnavailable(detail.clone()));
                (BlockedCode::BlockedDependencyUnavailable, detail)
            })?;

            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let read = reader.read_line(&mut line).map_err(|e| {
                let detail = format!("timeout ou falha de leitura do arkhe-safety-daemon: {e}");
                self.notify_preemption(SafetyPreemptionReason::IpcUnavailable(detail.clone()));
                (BlockedCode::BlockedDependencyUnavailable, detail)
            })?;
            if read == 0 {
                let detail = "arkhe-safety-daemon encerrou conexão sem resposta".to_string();
                self.notify_preemption(SafetyPreemptionReason::IpcUnavailable(detail.clone()));
                return Err((BlockedCode::BlockedDependencyUnavailable, detail));
            }

            let resp: IpcActuatorCommandResponse =
                serde_json::from_str(line.trim()).map_err(|e| {
                    let detail = format!("resposta malformada do arkhe-safety-daemon: {e}");
                    self.notify_preemption(SafetyPreemptionReason::IpcUnavailable(detail.clone()));
                    (BlockedCode::BlockedDependencyUnavailable, detail)
                })?;

            if !resp.clamps_active {
                let detail =
                    "arkhe-safety-daemon reportou clamps inativos; falhando fechado".to_string();
                self.notify_preemption(SafetyPreemptionReason::IpcUnavailable(detail.clone()));
                return Err((BlockedCode::BlockedDependencyUnavailable, detail));
            }

            let Some(eval) = resp.command_evaluation else {
                let detail = format!(
                    "resposta do arkhe-safety-daemon sem command_evaluation (code={})",
                    resp.code
                );
                self.notify_preemption(SafetyPreemptionReason::IpcUnavailable(detail.clone()));
                return Err((BlockedCode::BlockedDependencyUnavailable, detail));
            };

            if !eval.pre_token_clamp_applied {
                let detail =
                    "arkhe-safety-daemon não confirmou pre_token_clamp_applied".to_string();
                self.notify_preemption(SafetyPreemptionReason::IpcUnavailable(detail.clone()));
                return Err((BlockedCode::BlockedDependencyUnavailable, detail));
            }

            if eval.fail_closed_triggered || eval.clamped.telemetry_corrupted {
                let detail = format!(
                    "arkhe-safety-daemon acionou fail-closed por telemetria corrompida (code={})",
                    resp.code
                );
                self.notify_preemption(SafetyPreemptionReason::TelemetryCorrupted(detail.clone()));
                return Err((BlockedCode::BlockedSafetyViolation, detail));
            }

            if resp.watchdog_level != "HEALTHY" {
                let detail = format!(
                    "watchdog do arkhe-safety-daemon escalonado: {}",
                    resp.watchdog_level
                );
                self.notify_preemption(SafetyPreemptionReason::WatchdogEscalation {
                    level: resp.watchdog_level.clone(),
                    detail: detail.clone(),
                });
                return Err((BlockedCode::BlockedSafetyViolation, detail));
            }

            if resp.safety_state != EStopState::Nominal || eval.safety_state != EStopState::Nominal
            {
                let state = if resp.safety_state != EStopState::Nominal {
                    resp.safety_state
                } else {
                    eval.safety_state
                };
                let detail = format!(
                    "arkhe-safety-daemon vetou atuação em estado {:?} (code={})",
                    state, resp.code
                );
                self.notify_preemption(SafetyPreemptionReason::SafetyDaemonEStop {
                    state,
                    detail: detail.clone(),
                });
                return Err((BlockedCode::BlockedSafetyViolation, detail));
            }

            if !resp.ok || !eval.released_to_wbc {
                let err_detail = resp.error.unwrap_or_else(|| {
                    format!("comando vetado pelo safety daemon ({})", resp.code)
                });
                return match eval.token_verdict.as_str() {
                    "MISSING" | "INVALID_FORMAT" | "INVALID_SIGNATURE" => {
                        Err((BlockedCode::BlockedInvalidToken, err_detail))
                    }
                    "VERIFIER_UNAVAILABLE" => {
                        self.notify_preemption(SafetyPreemptionReason::IpcUnavailable(
                            err_detail.clone(),
                        ));
                        Err((BlockedCode::BlockedDependencyUnavailable, err_detail))
                    }
                    _ => Err((BlockedCode::BlockedSafetyViolation, err_detail)),
                };
            }

            if !eval.clamped.torque_nm.is_finite()
                || !eval.clamped.velocity_rad_s.is_finite()
                || !eval.clamped.position_rad.is_finite()
            {
                let detail =
                    "valores limitados retornados pelo arkhe-safety-daemon não são finitos"
                        .to_string();
                self.notify_preemption(SafetyPreemptionReason::TelemetryCorrupted(detail.clone()));
                return Err((BlockedCode::BlockedSafetyViolation, detail));
            }

            let applied_torque_ratio = if proposal.requested_torque_nm.abs() > f64::EPSILON {
                let ratio_scale =
                    (eval.clamped.torque_nm.abs() / proposal.requested_torque_nm.abs()).min(1.0);
                (proposal.requested_torque_ratio * ratio_scale).clamp(0.0, 1.0)
            } else {
                proposal.requested_torque_ratio.clamp(0.0, 1.0)
            };

            Ok(SafeActuatorCommand {
                actuator_id: proposal.actuator_id.clone(),
                proposal_hash: proposal.proposal_hash,
                nonce: proposal.nonce,
                context_id: proposal.context_id,
                requested_torque_ratio: proposal.requested_torque_ratio,
                applied_torque_ratio,
                torque_clamped: eval.clamped.torque_clamped,
                applied_torque_nm: eval.clamped.torque_nm,
                applied_velocity_rad_s: eval.clamped.velocity_rad_s,
                applied_position_rad: eval.clamped.position_rad,
                velocity_clamped: eval.clamped.velocity_clamped,
                position_clamped: eval.clamped.position_clamped,
                payload: proposal.payload.clone(),
            })
        }
    }
}

mod serde_sig64 {
    use serde::{de, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 64], D::Error> {
        struct Sig64Visitor;

        impl<'de> de::Visitor<'de> for Sig64Visitor {
            type Value = [u8; 64];

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("exatamente 64 bytes de assinatura Ed25519")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = [0u8; 64];
                for (idx, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(idx, &self))?;
                }
                Ok(out)
            }
        }

        deserializer.deserialize_bytes(Sig64Visitor)
    }
}

/// Token criptográfico vinculado à tupla `(proposal_hash, state_hash, nonce, context_id, expires_at_ns)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationToken {
    pub proposal_hash: Digest32,
    pub state_hash: Digest32,
    pub nonce: Digest32,
    pub context_id: Digest32,
    pub expires_at_ns: i64,
    /// Assinatura Ed25519 (64 bytes) sobre `compute_token_signing_digest(...)` (`AAE-1`, `AAE-4`).
    #[serde(with = "serde_sig64")]
    pub signature: [u8; 64],
    /// MAC simétrico legado mantido para compatibilidade com `InMemoryAuthorizationStore`.
    pub mac: Digest32,
}

/// Calcula o digest canônico de vínculo sobre `(proposal_hash, state_hash, nonce, context_id)`.
pub fn compute_action_binding(
    proposal_hash: Digest32,
    state_hash: Digest32,
    nonce: Digest32,
    context_id: Digest32,
) -> Digest32 {
    let mut buf = [0u8; 128];
    buf[0..32].copy_from_slice(&proposal_hash.0);
    buf[32..64].copy_from_slice(&state_hash.0);
    buf[64..96].copy_from_slice(&nonce.0);
    buf[96..128].copy_from_slice(&context_id.0);
    Digest32::blake3(AAE_BINDING_DOMAIN, &buf)
}

/// Calcula o digest canônico assinado via Ed25519 sobre
/// `(proposal_hash, state_hash, nonce, context_id, expires_at_ns)`.
pub fn compute_token_signing_digest(
    proposal_hash: Digest32,
    state_hash: Digest32,
    nonce: Digest32,
    context_id: Digest32,
    expires_at_ns: i64,
) -> Digest32 {
    let binding = compute_action_binding(proposal_hash, state_hash, nonce, context_id);
    let mut buf = [0u8; 40];
    buf[0..32].copy_from_slice(&binding.0);
    buf[32..40].copy_from_slice(&expires_at_ns.to_le_bytes());
    Digest32::blake3(AAE_TOKEN_SIGNING_DOMAIN, &buf)
}

/// Calcula o MAC BLAKE3 autenticado legado para um token de autorização.
pub fn compute_token_mac(secret_key: &[u8; 32], binding: Digest32, expires_at_ns: i64) -> Digest32 {
    let mut buf = [0u8; 72];
    buf[0..32].copy_from_slice(secret_key);
    buf[32..64].copy_from_slice(&binding.0);
    buf[64..72].copy_from_slice(&expires_at_ns.to_le_bytes());
    Digest32::blake3(AAE_TOKEN_MAC_DOMAIN, &buf)
}

#[inline]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Erro retornado pelo `AuthorizationStore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationStoreError {
    Unavailable(String),
    InvalidToken(String),
}

/// Repositório de chaves/políticas de autorização consultado no caminho crítico.
pub trait AuthorizationStore: Send + Sync {
    /// Verifica saúde imediata do store (fail-closed em caso de indisponibilidade/corrupção).
    fn health_check(&self) -> Result<(), String>;

    /// Valida a autenticidade criptográfica do token sobre suas declarações internas.
    fn verify_token(&self, token: &AuthorizationToken) -> Result<(), AuthorizationStoreError>;
}

/// Repositório canônico de verificação Ed25519 (`ed25519-dalek`) sobre o digest de vínculo
/// `(proposal_hash, state_hash, nonce, context_id, expires_at_ns)` (`AAE-1`, `AAE-4`).
pub struct Ed25519AuthorizationStore {
    verifying_key: VerifyingKey,
    healthy: AtomicBool,
}

impl Ed25519AuthorizationStore {
    pub fn new(verifying_key: VerifyingKey) -> Self {
        Self {
            verifying_key,
            healthy: AtomicBool::new(true),
        }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key
    }

    /// Emite um token assinado com Ed25519 sobre o digest canônico de vínculo.
    pub fn sign_token(
        signing_key: &SigningKey,
        proposal_hash: Digest32,
        state_hash: Digest32,
        nonce: Digest32,
        context_id: Digest32,
        expires_at_ns: i64,
    ) -> AuthorizationToken {
        let digest = compute_token_signing_digest(
            proposal_hash,
            state_hash,
            nonce,
            context_id,
            expires_at_ns,
        );
        let signature = signing_key.sign(&digest.0).to_bytes();
        AuthorizationToken {
            proposal_hash,
            state_hash,
            nonce,
            context_id,
            expires_at_ns,
            signature,
            mac: Digest32([0u8; 32]),
        }
    }

    /// Marca o store como saudável ou indisponível/corrompido (watchdog AAE-5).
    pub fn set_healthy(&self, healthy: bool) {
        self.healthy.store(healthy, Ordering::Release);
    }
}

impl AuthorizationStore for Ed25519AuthorizationStore {
    fn health_check(&self) -> Result<(), String> {
        if self.healthy.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err("ed25519_authorization_store indisponível ou corrompido".into())
        }
    }

    fn verify_token(&self, token: &AuthorizationToken) -> Result<(), AuthorizationStoreError> {
        if !self.healthy.load(Ordering::Acquire) {
            return Err(AuthorizationStoreError::Unavailable(
                "ed25519_authorization_store indisponível ou corrompido".into(),
            ));
        }
        let digest = compute_token_signing_digest(
            token.proposal_hash,
            token.state_hash,
            token.nonce,
            token.context_id,
            token.expires_at_ns,
        );
        let signature = Signature::from_bytes(&token.signature);
        self.verifying_key
            .verify_strict(&digest.0, &signature)
            .map_err(|_| {
                AuthorizationStoreError::InvalidToken(
                    "assinatura Ed25519 do token de autorização inválida".into(),
                )
            })
    }
}

/// Implementação concorrente em memória de `AuthorizationStore` com chave simétrica BLAKE3
/// mantida para compatibilidade de testes legados (prefira [`Ed25519AuthorizationStore`]).
pub struct InMemoryAuthorizationStore {
    secret_key: [u8; 32],
    healthy: AtomicBool,
}

impl InMemoryAuthorizationStore {
    pub fn new(secret_key: [u8; 32]) -> Self {
        Self {
            secret_key,
            healthy: AtomicBool::new(true),
        }
    }

    /// Emite um token criptográfico válido para `(proposal_hash, state_hash, nonce, context_id)`.
    pub fn issue_token(
        &self,
        proposal_hash: Digest32,
        state_hash: Digest32,
        nonce: Digest32,
        context_id: Digest32,
        expires_at_ns: i64,
    ) -> AuthorizationToken {
        let binding = compute_action_binding(proposal_hash, state_hash, nonce, context_id);
        let mac = compute_token_mac(&self.secret_key, binding, expires_at_ns);
        AuthorizationToken {
            proposal_hash,
            state_hash,
            nonce,
            context_id,
            expires_at_ns,
            signature: [0u8; 64],
            mac,
        }
    }

    /// Marca o store como saudável ou indisponível/corrompido (watchdog AAE-5).
    pub fn set_healthy(&self, healthy: bool) {
        self.healthy.store(healthy, Ordering::Release);
    }
}

impl AuthorizationStore for InMemoryAuthorizationStore {
    fn health_check(&self) -> Result<(), String> {
        if self.healthy.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err("authorization_store indisponível ou corrompido".into())
        }
    }

    fn verify_token(&self, token: &AuthorizationToken) -> Result<(), AuthorizationStoreError> {
        if !self.healthy.load(Ordering::Acquire) {
            return Err(AuthorizationStoreError::Unavailable(
                "authorization_store indisponível ou corrompido".into(),
            ));
        }
        let binding = compute_action_binding(
            token.proposal_hash,
            token.state_hash,
            token.nonce,
            token.context_id,
        );
        let expected = compute_token_mac(&self.secret_key, binding, token.expires_at_ns);
        if ct_eq_32(&expected.0, &token.mac.0) {
            Ok(())
        } else {
            Err(AuthorizationStoreError::InvalidToken(
                "assinatura/MAC criptográfico do token inválido".into(),
            ))
        }
    }
}

/// Interface de despacho para o atuador após aprovação em todas as barreiras.
pub trait ActuatorDispatcher: Send + Sync {
    fn dispatch(&self, command: &SafeActuatorCommand) -> Result<Vec<u8>, String>;
}

/// Recibo emitido exclusivamente quando uma ação é aprovada e despachada.
#[derive(Debug, Clone, PartialEq)]
pub struct ExecutionReceipt {
    pub binding: Digest32,
    pub requested_torque_ratio: f64,
    pub applied_torque_ratio: f64,
    pub torque_clamped: bool,
    pub applied_torque_nm: f64,
    pub applied_velocity_rad_s: f64,
    pub applied_position_rad: f64,
    pub velocity_clamped: bool,
    pub position_clamped: bool,
    pub safety_evaluated_before_token: bool,
    pub actuator_response: Vec<u8>,
}

/// Decisão determinística do `AuthorizedActionExecutor`.
#[derive(Debug, Clone, PartialEq)]
pub enum ExecutionDecision {
    Approved(ExecutionReceipt),
    Blocked { code: BlockedCode, reason: String },
}

impl ExecutionDecision {
    pub fn is_approved(&self) -> bool {
        matches!(self, Self::Approved(_))
    }

    pub fn blocked_code(&self) -> Option<BlockedCode> {
        match self {
            Self::Blocked { code, .. } => Some(*code),
            Self::Approved(_) => None,
        }
    }
}

/// Configuração da camada híbrida de nonces e WAL SQLite.
#[derive(Debug, Clone)]
pub struct HybridNonceWalConfig {
    pub nonce_db_path: PathBuf,
    pub initial_kill_switch_mode: InitialKillSwitchMode,
    /// Intervalo (em registros) entre checkpoints `PASSIVE` assíncronos no WAL.
    pub checkpoint_interval: usize,
}

impl HybridNonceWalConfig {
    pub fn halted(nonce_db_path: impl Into<PathBuf>) -> Self {
        Self {
            nonce_db_path: nonce_db_path.into(),
            initial_kill_switch_mode: InitialKillSwitchMode::Halted,
            checkpoint_interval: 1024,
        }
    }
}

#[derive(Clone, Copy)]
struct WalNonceRecord {
    nonce: Digest32,
    proposal_hash: Digest32,
    state_hash: Digest32,
    context_id: Digest32,
    consumed_at_ns: i64,
}

enum WalCommand {
    RecordNonce(WalNonceRecord),
    ToggleKillSwitch {
        engage: bool,
        operator: String,
        reason: String,
        now_ns: i64,
        reply: mpsc::SyncSender<Result<GlobalKillSwitchState, String>>,
    },
    ReadKillSwitch {
        reply: mpsc::SyncSender<Result<GlobalKillSwitchState, String>>,
    },
    HealthCheck {
        reply: mpsc::SyncSender<Result<(), (BlockedCode, String)>>,
    },
    Flush {
        reply: mpsc::SyncSender<Result<(), String>>,
    },
    Shutdown {
        reply: mpsc::SyncSender<Result<(), String>>,
    },
    /// Simula queda abrupta do handle de banco para validação fail-closed (AAE-5).
    AbortHandle {
        reply: mpsc::SyncSender<()>,
    },
}

fn open_and_initialize_sqlite(
    path: &Path,
    initial_mode: InitialKillSwitchMode,
) -> Result<(Connection, Vec<Digest32>, u8), String> {
    if path == Path::new(":memory:") || path.as_os_str().is_empty() {
        return Err("nonce_db_path requer arquivo durável em disco".into());
    }
    let mut conn = Connection::open(path).map_err(|e| format!("falha ao abrir nonce_db: {e}"))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| format!("falha ao configurar busy_timeout: {e}"))?;

    // Integridade fail-closed antes de qualquer escrita ou hidratação.
    let integrity: String = conn
        .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
        .map_err(|e| format!("falha de integridade em nonce_db: {e}"))?;
    if integrity != "ok" {
        return Err(format!("nonce_db corrompido: {integrity}"));
    }

    conn.execute_batch(
        "PRAGMA locking_mode = EXCLUSIVE;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         CREATE TABLE IF NOT EXISTS aae_consumed_nonces(
             nonce BLOB PRIMARY KEY NOT NULL,
             proposal_hash BLOB NOT NULL,
             state_hash BLOB NOT NULL,
             context_id BLOB NOT NULL,
             consumed_at_ns INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS broker_kill_switch_audit(
             seq INTEGER PRIMARY KEY AUTOINCREMENT,
             epoch INTEGER NOT NULL,
             engaged INTEGER NOT NULL CHECK(engaged IN (0, 1)),
             operator TEXT NOT NULL,
             reason TEXT NOT NULL,
             updated_at_ns INTEGER NOT NULL
         );",
    )
    .map_err(|e| format!("falha ao inicializar schema WAL: {e}"))?;

    // Inicializa broker_global_kill_switch somente se a tabela ainda não existir.
    // Se a linha singleton foi removida de um banco existente, NÃO reinserir (fail-closed).
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| format!("falha na transação de inicialização do kill switch: {e}"))?;
    let existed: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='broker_global_kill_switch')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("falha ao inspecionar tabela de kill switch: {e}"))?;
    if !existed {
        tx.execute_batch(
            "CREATE TABLE broker_global_kill_switch(
                 id INTEGER PRIMARY KEY CHECK(id = 1),
                 engaged INTEGER NOT NULL CHECK(engaged IN (0, 1)),
                 reason TEXT NOT NULL DEFAULT '',
                 updated_by TEXT NOT NULL DEFAULT '',
                 updated_at_ns INTEGER NOT NULL DEFAULT 0,
                 epoch INTEGER NOT NULL DEFAULT 0
             );",
        )
        .map_err(|e| format!("falha ao criar tabela de kill switch: {e}"))?;
        match initial_mode {
            InitialKillSwitchMode::Halted => {
                tx.execute(
                    "INSERT INTO broker_global_kill_switch(id, engaged, reason, updated_by, updated_at_ns, epoch)
                     VALUES(1, 1, 'initial_conservative_halt', 'system:init', 0, 0)",
                    [],
                )
                .map_err(|e| format!("falha ao inserir estado inicial Halted: {e}"))?;
                tx.execute(
                    "INSERT INTO broker_kill_switch_audit(epoch, engaged, operator, reason, updated_at_ns)
                     VALUES(0, 1, 'system:init', 'initial_conservative_halt', 0)",
                    [],
                )
                .map_err(|e| format!("falha ao auditar estado inicial Halted: {e}"))?;
            }
            InitialKillSwitchMode::Open => {
                tx.execute(
                    "INSERT INTO broker_global_kill_switch(id, engaged, reason, updated_by, updated_at_ns, epoch)
                     VALUES(1, 0, '', '', 0, 0)",
                    [],
                )
                .map_err(|e| format!("falha ao inserir estado inicial Open: {e}"))?;
            }
        }
    }
    tx.commit()
        .map_err(|e| format!("falha ao confirmar inicialização do kill switch: {e}"))?;

    let ks_state = read_kill_switch_code(&conn);

    // Hidrata tabela de nonces em memória a partir do banco persistido.
    let mut nonces = Vec::new();
    {
        let mut stmt = conn
            .prepare("SELECT nonce FROM aae_consumed_nonces")
            .map_err(|e| format!("falha ao preparar hidratação de nonces: {e}"))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, Vec<u8>>(0))
            .map_err(|e| format!("falha ao ler nonces persistidos: {e}"))?;
        for row in rows {
            let raw = row.map_err(|e| format!("falha ao decodificar nonce persistido: {e}"))?;
            let bytes: [u8; 32] = raw
                .try_into()
                .map_err(|_| "nonce corrompido em aae_consumed_nonces".to_owned())?;
            nonces.push(Digest32(bytes));
        }
    }

    Ok((conn, nonces, ks_state))
}

fn read_kill_switch_code(conn: &Connection) -> u8 {
    let raw_engaged: Option<i64> = conn
        .query_row(
            "SELECT engaged FROM broker_global_kill_switch WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    match evaluate_kill_switch(raw_engaged) {
        ObservedKillSwitch::Disengaged => KS_DISENGAGED,
        ObservedKillSwitch::Engaged => KS_ENGAGED,
        ObservedKillSwitch::Unavailable => KS_UNAVAILABLE,
    }
}

fn read_kill_switch_state(conn: &Connection) -> Result<GlobalKillSwitchState, String> {
    let row: Option<(i64, String, String, i64, i64)> = conn
        .query_row(
            "SELECT engaged, reason, updated_by, updated_at_ns, epoch
             FROM broker_global_kill_switch WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(|e| format!("kill_switch_state_unavailable: {e}"))?;
    let Some((engaged, reason, updated_by, updated_at_ns, epoch)) = row else {
        return Err("kill_switch_state_unavailable: linha singleton ausente".into());
    };
    let engaged = match evaluate_kill_switch(Some(engaged)) {
        ObservedKillSwitch::Disengaged => false,
        ObservedKillSwitch::Engaged => true,
        ObservedKillSwitch::Unavailable => {
            return Err(format!("kill_switch_state_corrupted: {engaged}"));
        }
    };
    let epoch =
        u64::try_from(epoch).map_err(|_| format!("kill_switch_state_corrupted: epoch {epoch}"))?;
    Ok(GlobalKillSwitchState {
        engaged,
        reason,
        updated_by,
        updated_at_ns,
        epoch,
    })
}

fn toggle_kill_switch_in_conn(
    conn: &mut Connection,
    engage: bool,
    operator: &str,
    reason: &str,
    now_ns: i64,
) -> Result<GlobalKillSwitchState, String> {
    if operator.trim().is_empty() || reason.trim().is_empty() {
        return Err("operador e motivo são obrigatórios para alternar o kill switch".into());
    }
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| format!("falha na transação do kill switch: {e}"))?;
    let current = read_kill_switch_state(&tx)?;
    let next_epoch = current
        .epoch
        .checked_add(1)
        .ok_or_else(|| "overflow de epoch no kill switch".to_owned())?;
    let engaged_int = i64::from(engage);
    let updated = tx
        .execute(
            "UPDATE broker_global_kill_switch
             SET engaged = ?1, reason = ?2, updated_by = ?3, updated_at_ns = ?4, epoch = ?5
             WHERE id = 1",
            params![engaged_int, reason, operator, now_ns, next_epoch as i64],
        )
        .map_err(|e| format!("falha ao atualizar kill switch: {e}"))?;
    if updated != 1 {
        return Err("kill_switch_state_unavailable: linha singleton ausente".into());
    }
    tx.execute(
        "INSERT INTO broker_kill_switch_audit(epoch, engaged, operator, reason, updated_at_ns)
         VALUES(?1, ?2, ?3, ?4, ?5)",
        params![next_epoch as i64, engaged_int, operator, reason, now_ns],
    )
    .map_err(|e| format!("falha ao gravar auditoria do kill switch: {e}"))?;
    tx.commit()
        .map_err(|e| format!("falha ao confirmar kill switch: {e}"))?;
    Ok(GlobalKillSwitchState {
        engaged: engage,
        reason: reason.to_owned(),
        updated_by: operator.to_owned(),
        updated_at_ns: now_ns,
        epoch: next_epoch,
    })
}

fn persist_nonce_batch(conn: &mut Connection, batch: &[WalNonceRecord]) -> Result<(), String> {
    if batch.is_empty() {
        return Ok(());
    }
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| format!("falha ao iniciar transação WAL: {e}"))?;
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT OR IGNORE INTO aae_consumed_nonces(nonce, proposal_hash, state_hash, context_id, consumed_at_ns)
                 VALUES(?1, ?2, ?3, ?4, ?5)",
            )
            .map_err(|e| format!("falha ao preparar insert WAL: {e}"))?;
        for rec in batch {
            stmt.execute(params![
                &rec.nonce.0[..],
                &rec.proposal_hash.0[..],
                &rec.state_hash.0[..],
                &rec.context_id.0[..],
                rec.consumed_at_ns,
            ])
            .map_err(|e| format!("falha ao persistir nonce no WAL: {e}"))?;
        }
    }
    tx.commit()
        .map_err(|e| format!("falha ao confirmar transação WAL: {e}"))?;
    Ok(())
}

fn run_wal_worker(
    mut conn: Connection,
    rx: mpsc::Receiver<WalCommand>,
    healthy: Arc<AtomicBool>,
    kill_switch_state: Arc<AtomicU8>,
    checkpoint_interval: usize,
) {
    let checkpoint_every = checkpoint_interval.max(1);
    let mut writes_since_checkpoint = 0usize;
    let mut batch = Vec::with_capacity(WAL_MAX_BATCH);

    while let Ok(cmd) = rx.recv() {
        match cmd {
            WalCommand::RecordNonce(first) => {
                batch.clear();
                batch.push(first);
                let mut pending_control: Option<WalCommand> = None;
                while batch.len() < WAL_MAX_BATCH {
                    match rx.try_recv() {
                        Ok(WalCommand::RecordNonce(rec)) => batch.push(rec),
                        Ok(other) => {
                            pending_control = Some(other);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                if persist_nonce_batch(&mut conn, &batch).is_err() {
                    healthy.store(false, Ordering::Release);
                } else {
                    writes_since_checkpoint += batch.len();
                    if writes_since_checkpoint >= checkpoint_every {
                        if conn
                            .execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
                            .is_err()
                        {
                            healthy.store(false, Ordering::Release);
                        }
                        writes_since_checkpoint = 0;
                    }
                }
                if let Some(ctrl) = pending_control {
                    if handle_control_command(
                        &mut conn,
                        ctrl,
                        &healthy,
                        &kill_switch_state,
                        &mut writes_since_checkpoint,
                    ) {
                        break;
                    }
                }
            }
            ctrl => {
                if handle_control_command(
                    &mut conn,
                    ctrl,
                    &healthy,
                    &kill_switch_state,
                    &mut writes_since_checkpoint,
                ) {
                    break;
                }
            }
        }
    }
}

/// Retorna `true` se a thread de WAL deve encerrar.
fn handle_control_command(
    conn: &mut Connection,
    cmd: WalCommand,
    healthy: &Arc<AtomicBool>,
    kill_switch_state: &Arc<AtomicU8>,
    writes_since_checkpoint: &mut usize,
) -> bool {
    match cmd {
        WalCommand::RecordNonce(rec) => {
            if persist_nonce_batch(conn, &[rec]).is_err() {
                healthy.store(false, Ordering::Release);
            }
            false
        }
        WalCommand::ToggleKillSwitch {
            engage,
            operator,
            reason,
            now_ns,
            reply,
        } => {
            let res = toggle_kill_switch_in_conn(conn, engage, &operator, &reason, now_ns);
            match &res {
                Ok(state) => {
                    kill_switch_state.store(
                        if state.engaged {
                            KS_ENGAGED
                        } else {
                            KS_DISENGAGED
                        },
                        Ordering::Release,
                    );
                }
                Err(err) if err.contains("kill_switch_state_") => {
                    kill_switch_state.store(KS_UNAVAILABLE, Ordering::Release);
                    healthy.store(false, Ordering::Release);
                }
                Err(_) => {}
            }
            let _ = reply.send(res);
            false
        }
        WalCommand::ReadKillSwitch { reply } => {
            let res = read_kill_switch_state(conn);
            if let Ok(state) = &res {
                kill_switch_state.store(
                    if state.engaged {
                        KS_ENGAGED
                    } else {
                        KS_DISENGAGED
                    },
                    Ordering::Release,
                );
            } else {
                kill_switch_state.store(KS_UNAVAILABLE, Ordering::Release);
                healthy.store(false, Ordering::Release);
            }
            let _ = reply.send(res);
            false
        }
        WalCommand::HealthCheck { reply } => {
            let check = (|| -> Result<(), (BlockedCode, String)> {
                let integrity: String = conn
                    .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
                    .map_err(|e| {
                    healthy.store(false, Ordering::Release);
                    (
                        BlockedCode::BlockedDependencyUnavailable,
                        format!("falha de integridade em nonce_db: {e}"),
                    )
                })?;
                if integrity != "ok" {
                    healthy.store(false, Ordering::Release);
                    return Err((
                        BlockedCode::BlockedDependencyUnavailable,
                        format!("nonce_db corrompido: {integrity}"),
                    ));
                }
                let ks = read_kill_switch_code(conn);
                kill_switch_state.store(ks, Ordering::Release);
                match ks {
                    KS_DISENGAGED => Ok(()),
                    KS_ENGAGED => Err((
                        BlockedCode::BlockedKillSwitch,
                        "kill switch global engajado".into(),
                    )),
                    _ => {
                        healthy.store(false, Ordering::Release);
                        Err((
                            BlockedCode::BlockedDependencyUnavailable,
                            "estado do kill switch indisponível ou corrompido".into(),
                        ))
                    }
                }
            })();
            let _ = reply.send(check);
            false
        }
        WalCommand::Flush { reply } => {
            let res = conn
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .map_err(|e| {
                    healthy.store(false, Ordering::Release);
                    format!("falha no checkpoint WAL: {e}")
                });
            *writes_since_checkpoint = 0;
            let _ = reply.send(res);
            false
        }
        WalCommand::Shutdown { reply } => {
            let res = conn
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .map_err(|e| format!("falha no checkpoint de encerramento: {e}"));
            let _ = reply.send(res);
            true
        }
        WalCommand::AbortHandle { reply } => {
            healthy.store(false, Ordering::Release);
            let _ = reply.send(());
            true
        }
    }
}

/// Executor híbrido de ações autorizadas (`AuthorizedActionExecutor`).
///
/// Projetado para acesso concorrente sem contenção global (`&self` em `execute`)
/// por meio de `Arc<AuthorizedActionExecutor>`.
pub struct AuthorizedActionExecutor<
    A: AuthorizationStore,
    D: ActuatorDispatcher,
    S: SafetyPlaneGuard = SafetyLayer,
> {
    safety_guard: S,
    authorization_store: A,
    dispatcher: D,
    nonce_shards: [Mutex<HashSet<Digest32>>; NONCE_SHARDS],
    wal_tx: mpsc::Sender<WalCommand>,
    wal_worker: Mutex<Option<JoinHandle<()>>>,
    nonce_db_healthy: Arc<AtomicBool>,
    kill_switch_state: Arc<AtomicU8>,
    nonce_db_path: PathBuf,
}

impl<A: AuthorizationStore, D: ActuatorDispatcher> AuthorizedActionExecutor<A, D, SafetyLayer> {
    pub fn safety_layer(&self) -> SafetyLayer {
        self.safety_guard
    }
}

impl<A: AuthorizationStore, D: ActuatorDispatcher, S: SafetyPlaneGuard>
    AuthorizedActionExecutor<A, D, S>
{
    /// Construtor conservador fail-closed (`InitialKillSwitchMode::Halted`).
    pub fn open_halted(
        nonce_db_path: impl Into<PathBuf>,
        safety_guard: S,
        authorization_store: A,
        dispatcher: D,
    ) -> Result<Self, String> {
        Self::open(
            HybridNonceWalConfig::halted(nonce_db_path),
            safety_guard,
            authorization_store,
            dispatcher,
        )
    }

    /// Abre o executor hidratando a tabela concorrente em memória a partir de `nonce_db_path`.
    pub fn open(
        config: HybridNonceWalConfig,
        safety_guard: S,
        authorization_store: A,
        dispatcher: D,
    ) -> Result<Self, String> {
        authorization_store
            .health_check()
            .map_err(|e| format!("BLOCKED_DEPENDENCY_UNAVAILABLE: {e}"))?;

        let (conn, hydrated_nonces, ks_code) =
            open_and_initialize_sqlite(&config.nonce_db_path, config.initial_kill_switch_mode)?;

        let nonce_shards: [Mutex<HashSet<Digest32>>; NONCE_SHARDS] =
            std::array::from_fn(|_| Mutex::new(HashSet::new()));
        for nonce in hydrated_nonces {
            let shard_idx = (nonce.0[0] as usize) & (NONCE_SHARDS - 1);
            nonce_shards[shard_idx]
                .lock()
                .map_err(|_| "shard de nonce envenenado durante hidratação".to_owned())?
                .insert(nonce);
        }

        let nonce_db_healthy = Arc::new(AtomicBool::new(ks_code != KS_UNAVAILABLE));
        let kill_switch_state = Arc::new(AtomicU8::new(ks_code));
        let (wal_tx, wal_rx) = mpsc::channel();

        let worker_healthy = Arc::clone(&nonce_db_healthy);
        let worker_ks = Arc::clone(&kill_switch_state);
        let checkpoint_interval = config.checkpoint_interval;
        let handle = thread::Builder::new()
            .name("aae-wal-writer".into())
            .spawn(move || {
                run_wal_worker(conn, wal_rx, worker_healthy, worker_ks, checkpoint_interval);
            })
            .map_err(|e| format!("falha ao iniciar thread WAL: {e}"))?;

        Ok(Self {
            safety_guard,
            authorization_store,
            dispatcher,
            nonce_shards,
            wal_tx,
            wal_worker: Mutex::new(Some(handle)),
            nonce_db_healthy,
            kill_switch_state,
            nonce_db_path: config.nonce_db_path,
        })
    }

    pub fn nonce_db_path(&self) -> &Path {
        &self.nonce_db_path
    }

    pub fn safety_guard(&self) -> &S {
        &self.safety_guard
    }

    pub fn authorization_store(&self) -> &A {
        &self.authorization_store
    }

    pub fn dispatcher(&self) -> &D {
        &self.dispatcher
    }

    /// Engaja o kill switch global de forma persistente e atômica.
    pub fn engage_kill_switch(
        &self,
        operator: &AuthenticatedOperator,
        reason: &str,
        now_ns: i64,
    ) -> Result<GlobalKillSwitchState, String> {
        self.toggle_kill_switch(true, operator, reason, now_ns)
    }

    /// Desengaja o kill switch global após validação de operador autenticado.
    pub fn disengage_kill_switch(
        &self,
        operator: &AuthenticatedOperator,
        reason: &str,
        now_ns: i64,
    ) -> Result<GlobalKillSwitchState, String> {
        self.toggle_kill_switch(false, operator, reason, now_ns)
    }

    fn toggle_kill_switch(
        &self,
        engage: bool,
        operator: &AuthenticatedOperator,
        reason: &str,
        now_ns: i64,
    ) -> Result<GlobalKillSwitchState, String> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.wal_tx
            .send(WalCommand::ToggleKillSwitch {
                engage,
                operator: operator.as_str().to_owned(),
                reason: reason.to_owned(),
                now_ns,
                reply: tx,
            })
            .map_err(|_| {
                self.nonce_db_healthy.store(false, Ordering::Release);
                "canal WAL indisponível ao alternar kill switch".to_owned()
            })?;
        rx.recv().map_err(|_| {
            self.nonce_db_healthy.store(false, Ordering::Release);
            "thread WAL encerrada ao alternar kill switch".to_owned()
        })?
    }

    /// Lê o estado persistido do kill switch global no SQLite.
    pub fn global_kill_switch_state(&self) -> Result<GlobalKillSwitchState, String> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.wal_tx
            .send(WalCommand::ReadKillSwitch { reply: tx })
            .map_err(|_| {
                self.nonce_db_healthy.store(false, Ordering::Release);
                "canal WAL indisponível ao ler kill switch".to_owned()
            })?;
        rx.recv().map_err(|_| {
            self.nonce_db_healthy.store(false, Ordering::Release);
            "thread WAL encerrada ao ler kill switch".to_owned()
        })?
    }

    /// Executa verificação ativa do watchdog sobre `nonce_db`, kill switch e `authorization_store`.
    pub fn verify_health(&self) -> Result<(), (BlockedCode, String)> {
        if let Err(err) = self.authorization_store.health_check() {
            return Err((BlockedCode::BlockedDependencyUnavailable, err));
        }
        if !self.nonce_db_healthy.load(Ordering::Acquire) {
            return Err((
                BlockedCode::BlockedDependencyUnavailable,
                "nonce_db marcado como indisponível pelo watchdog".into(),
            ));
        }
        let (tx, rx) = mpsc::sync_channel(1);
        if self
            .wal_tx
            .send(WalCommand::HealthCheck { reply: tx })
            .is_err()
        {
            self.nonce_db_healthy.store(false, Ordering::Release);
            return Err((
                BlockedCode::BlockedDependencyUnavailable,
                "handle de nonce_db desconectado".into(),
            ));
        }
        rx.recv().unwrap_or_else(|_| {
            self.nonce_db_healthy.store(false, Ordering::Release);
            Err((
                BlockedCode::BlockedDependencyUnavailable,
                "thread de nonce_db não respondeu ao watchdog".into(),
            ))
        })
    }

    /// Força drenagem dos nonces enfileirados e checkpoint `TRUNCATE` no WAL.
    pub fn flush(&self) -> Result<(), String> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.wal_tx
            .send(WalCommand::Flush { reply: tx })
            .map_err(|_| {
                self.nonce_db_healthy.store(false, Ordering::Release);
                "canal WAL indisponível durante flush".to_owned()
            })?;
        rx.recv().map_err(|_| {
            self.nonce_db_healthy.store(false, Ordering::Release);
            "thread WAL encerrada durante flush".to_owned()
        })?
    }

    /// Encerra a thread de WAL drenando todos os registros e executando `fsync`/checkpoint final.
    pub fn shutdown(&self) -> Result<(), String> {
        let handle = self
            .wal_worker
            .lock()
            .map_err(|_| "lock do worker WAL envenenado".to_owned())?
            .take();
        if let Some(handle) = handle {
            let (tx, rx) = mpsc::sync_channel(1);
            let send_ok = self.wal_tx.send(WalCommand::Shutdown { reply: tx }).is_ok();
            let res = if send_ok {
                rx.recv()
                    .map_err(|_| "thread WAL encerrada antes da confirmação".to_owned())?
            } else {
                Ok(())
            };
            let _ = handle.join();
            return res;
        }
        Ok(())
    }

    /// Derruba o handle interno de `nonce_db` para validar o comportamento fail-closed (AAE-5).
    pub fn drop_nonce_db_handle(&self) {
        self.nonce_db_healthy.store(false, Ordering::Release);
        let (tx, rx) = mpsc::sync_channel(1);
        if self
            .wal_tx
            .send(WalCommand::AbortHandle { reply: tx })
            .is_ok()
        {
            let _ = rx.recv();
        }
        if let Ok(mut guard) = self.wal_worker.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
    }

    /// Executa o pipeline normativo `safety -> token -> nonce -> dispatch` com gate fail-closed.
    pub fn execute(
        &self,
        proposal: &ActionProposal,
        token: &AuthorizationToken,
        observed_state_hash: Digest32,
        now_ns: i64,
    ) -> ExecutionDecision {
        // Gate 0: Fail-closed kill switch e watchdog de dependências críticas (AAE-5).
        match self.kill_switch_state.load(Ordering::Acquire) {
            KS_DISENGAGED => {}
            KS_ENGAGED => {
                return ExecutionDecision::Blocked {
                    code: BlockedCode::BlockedKillSwitch,
                    reason: "kill switch global engajado".into(),
                };
            }
            _ => {
                return ExecutionDecision::Blocked {
                    code: BlockedCode::BlockedDependencyUnavailable,
                    reason: "estado do kill switch indisponível ou corrompido".into(),
                };
            }
        }

        if !self.nonce_db_healthy.load(Ordering::Acquire) {
            return ExecutionDecision::Blocked {
                code: BlockedCode::BlockedDependencyUnavailable,
                reason: "nonce_db indisponível ou corrompido".into(),
            };
        }

        if let Err(reason) = self.authorization_store.health_check() {
            return ExecutionDecision::Blocked {
                code: BlockedCode::BlockedDependencyUnavailable,
                reason,
            };
        }

        // Etapa 1: SafetyPlaneGuard executada OBRIGATORIAMENTE antes da validação de token (AAE-4, CG-2).
        let safe_command = match self.safety_guard.evaluate(proposal) {
            Ok(cmd) => cmd,
            Err((code, reason)) => {
                return ExecutionDecision::Blocked { code, reason };
            }
        };

        // Etapa 2: Validação criptográfica do token e vínculo com state_hash (AAE-1).
        if !ct_eq_32(&token.proposal_hash.0, &proposal.proposal_hash.0)
            || !ct_eq_32(&token.nonce.0, &proposal.nonce.0)
            || !ct_eq_32(&token.context_id.0, &proposal.context_id.0)
        {
            return ExecutionDecision::Blocked {
                code: BlockedCode::BlockedInvalidToken,
                reason: "tupla do token diverge de proposal_hash, nonce ou context_id".into(),
            };
        }

        if now_ns > token.expires_at_ns {
            return ExecutionDecision::Blocked {
                code: BlockedCode::BlockedInvalidToken,
                reason: "token de autorização expirado".into(),
            };
        }

        if let Err(err) = self.authorization_store.verify_token(token) {
            return match err {
                AuthorizationStoreError::Unavailable(reason) => ExecutionDecision::Blocked {
                    code: BlockedCode::BlockedDependencyUnavailable,
                    reason,
                },
                AuthorizationStoreError::InvalidToken(reason) => ExecutionDecision::Blocked {
                    code: BlockedCode::BlockedInvalidToken,
                    reason,
                },
            };
        }

        // Detecta qualquer mutação de 1 byte em state_hash ANTES de consumir o nonce (AAE-1).
        if !ct_eq_32(&token.state_hash.0, &observed_state_hash.0) {
            return ExecutionDecision::Blocked {
                code: BlockedCode::BlockedStateMutated,
                reason: "state_hash observado diverge do state_hash vinculado ao token".into(),
            };
        }

        let binding = compute_action_binding(
            proposal.proposal_hash,
            observed_state_hash,
            proposal.nonce,
            proposal.context_id,
        );

        // Etapa 3: Consumo atômico de nonce em memória + registro assíncrono em WAL (AAE-2, AAE-3, AAE-6).
        let shard_idx = (proposal.nonce.0[0] as usize) & (NONCE_SHARDS - 1);
        let inserted = match self.nonce_shards[shard_idx].lock() {
            Ok(mut shard) => shard.insert(proposal.nonce),
            Err(_) => {
                self.nonce_db_healthy.store(false, Ordering::Release);
                return ExecutionDecision::Blocked {
                    code: BlockedCode::BlockedDependencyUnavailable,
                    reason: "tabela concorrente de nonces envenenada".into(),
                };
            }
        };

        if !inserted {
            return ExecutionDecision::Blocked {
                code: BlockedCode::BlockedReplayNonce,
                reason: "nonce já consumido; replay bloqueado".into(),
            };
        }

        let wal_record = WalNonceRecord {
            nonce: proposal.nonce,
            proposal_hash: proposal.proposal_hash,
            state_hash: observed_state_hash,
            context_id: proposal.context_id,
            consumed_at_ns: now_ns,
        };
        if self
            .wal_tx
            .send(WalCommand::RecordNonce(wal_record))
            .is_err()
        {
            self.nonce_db_healthy.store(false, Ordering::Release);
            return ExecutionDecision::Blocked {
                code: BlockedCode::BlockedDependencyUnavailable,
                reason: "falha ao enfileirar nonce no WAL exclusivo".into(),
            };
        }

        // Etapa 4: Despacho do comando já limitado pela SafetyPlaneGuard.
        match self.dispatcher.dispatch(&safe_command) {
            Ok(actuator_response) => ExecutionDecision::Approved(ExecutionReceipt {
                binding,
                requested_torque_ratio: safe_command.requested_torque_ratio,
                applied_torque_ratio: safe_command.applied_torque_ratio,
                torque_clamped: safe_command.torque_clamped,
                applied_torque_nm: safe_command.applied_torque_nm,
                applied_velocity_rad_s: safe_command.applied_velocity_rad_s,
                applied_position_rad: safe_command.applied_position_rad,
                velocity_clamped: safe_command.velocity_clamped,
                position_clamped: safe_command.position_clamped,
                safety_evaluated_before_token: true,
                actuator_response,
            }),
            Err(reason) => ExecutionDecision::Blocked {
                code: BlockedCode::BlockedDispatchFailed,
                reason,
            },
        }
    }
}

impl<A: AuthorizationStore, D: ActuatorDispatcher, S: SafetyPlaneGuard> Drop
    for AuthorizedActionExecutor<A, D, S>
{
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
