//! Executor híbrido de ações autorizadas (`AuthorizedActionExecutor`) para laços de controle
//! de atuadores em tempo real.
//!
//! Ordem normativa obrigatória:
//! `fail-closed watchdog/kill switch -> safety -> token -> nonce -> dispatch`.
//!
//! Integra-se diretamente a:
//! - `arkhe_gate::SafetyPlane` embutido em memória via [`EmbeddedSafetyPlane`] (clamps
//!   determinísticos de torque, velocidade e posição + watchdog hierárquico + imutabilidade `CG-3`);
//! - verificação assimétrica Ed25519 via [`Ed25519AuthorizationStore`];
//! - despacho opcional para barramento EtherCAT de 33 DOF via [`EtherCatMailboxDispatcher`]
//!   (`#[cfg(feature = "ethercat-dispatch")]`);
//! - kill switch global fail-closed de `broker_sqlite` (`InitialKillSwitchMode::Halted`,
//!   `AuthenticatedOperator`, `GlobalKillSwitchState`) e modelo formal
//!   `kill_switch_model::evaluate_kill_switch`.
//!
//! # Aviso de conformidade (`CG-7`)
//!
//! O [`EmbeddedSafetyPlane`] executa a `SafetyPlane` no mesmo processo do `arkhe-kernel` para
//! atingir menor latência em bancada e simulação (`<= 100 us` p99 em `AAE-6`). Essa opção
//! **NÃO satisfaz `CG-7`** (isolamento independente de processo de SO ou MCU para a safety plane)
//! definido em `docs/humanoid/architecture-spec-v1.md`, pois um término abrupto do processo
//! `arkhe-kernel` encerra também a `SafetyPlane` embutida. Para conformidade completa de `CG-7`,
//! o executor deve ser pareado com um processo `safety_plane_daemon` ou MCU hardware independente.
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
use crate::kill_switch_model::{evaluate_kill_switch, ObservedKillSwitch};
use arkhe_core::Digest32;
#[cfg(feature = "ethercat-dispatch")]
use arkhe_ethercat_bus::{JointCommand, JointId, NonBlockingBusMailbox, OperationMode, DOF_COUNT};
pub use arkhe_gate::{
    SafetyCommand, SafetyDecision, SafetyLimits, SafetyPlane, SafetyRejection, WatchdogStage,
    REJECTED_AUTHORITY_VIOLATION,
};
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

/// Separação de domínio para a assinatura Ed25519 do token de autorização.
pub const AAE_TOKEN_SIGNATURE_DOMAIN: &[u8] = b"AKG:AAE:TOKEN-ED25519:v1\0";

/// Tamanho fixo do payload assinado pelo token Ed25519 (`domínio + binding[32] + expires_at_ns[8]`).
const AAE_TOKEN_SIGNING_PAYLOAD_LEN: usize = AAE_TOKEN_SIGNATURE_DOMAIN.len() + 32 + 8;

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
    /// Torque articular solicitado em N·m.
    pub requested_torque_nm: f64,
    /// Velocidade articular solicitada em rad/s.
    pub requested_velocity_radps: f64,
    /// Posição articular solicitada em rad.
    pub requested_position_rad: f64,
    pub payload: Vec<u8>,
}

/// Comando validado e limitado pelo [`EmbeddedSafetyPlane`] pré-token.
#[derive(Debug, Clone, PartialEq)]
pub struct SafeActuatorCommand {
    pub actuator_id: String,
    pub proposal_hash: Digest32,
    pub nonce: Digest32,
    pub context_id: Digest32,
    pub requested_torque_nm: f64,
    pub applied_torque_nm: f64,
    pub requested_velocity_radps: f64,
    pub applied_velocity_radps: f64,
    pub requested_position_rad: f64,
    pub applied_position_rad: f64,
    pub clamped: bool,
    pub watchdog_stage: WatchdogStage,
    pub payload: Vec<u8>,
}

/// Contrato síncrono da `SafetyPlane` consultada pelo `AuthorizedActionExecutor`
/// obrigatoriamente antes da validação de token e consumo de nonce (`AAE-4`, `CG-2`, `CG-3`, `CG-4`, `CG-7`).
pub trait SafetyPlaneClient: Send + Sync {
    /// Verifica a saúde e conectividade imediata da `SafetyPlane` (fail-closed).
    fn health_check(&self) -> Result<(), (BlockedCode, String)>;

    /// Retorna os limites físicos imutáveis configurados (`CG-3`).
    fn limits(&self) -> Result<SafetyLimits, (BlockedCode, String)>;

    /// Retorna o estágio atual do watchdog hierárquico (`CG-4`).
    fn watchdog_stage(&self) -> Result<WatchdogStage, (BlockedCode, String)>;

    /// Retorna o total acumulado de violações de autoridade rejeitadas (`CG-3`).
    fn authority_violations(&self) -> Result<u64, (BlockedCode, String)>;

    /// Retorna o total acumulado de ativações de clamp (`CG-2`).
    fn clamp_activations(&self) -> Result<u64, (BlockedCode, String)>;

    /// Encaminha um heartbeat para a `SafetyPlane`, reiniciando o watchdog.
    fn forward_heartbeat(&self, now_ns: i64) -> Result<WatchdogStage, (BlockedCode, String)>;

    /// Avança o watchdog hierárquico sem enviar heartbeat.
    fn tick_watchdog(&self, now_ns: i64) -> Result<WatchdogStage, (BlockedCode, String)>;

    /// Avalia comandos administrativos/de controle (rejeitando `DisableSafetyPlane` e `ModifyLimits`).
    fn evaluate_control_command(
        &self,
        cmd: SafetyCommand,
        now_ns: i64,
    ) -> Result<SafetyDecision, (BlockedCode, String)>;

    /// Aplica clamps físicos e valida `WatchdogStage` antes da etapa de token e nonce.
    ///
    /// Contrato normativo: `WatchdogStage::DeEnergized` DEVE retornar
    /// `Err((BlockedCode::BlockedSafetyViolation, _))` sem aprovar ou zerar silenciosamente.
    fn enforce(
        &self,
        proposal: &ActionProposal,
        now_ns: i64,
    ) -> Result<SafeActuatorCommand, (BlockedCode, String)>;
}

/// Estado durável de uma reserva de nonce no journal binário (`AAE-2`, `AAE-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum NonceRecordState {
    /// Nonce reservado e sincronizado antes do despacho físico; resultado externo ainda incerto.
    Uncertain = 1,
    /// Despacho confirmado com sucesso pelo atuador/barramento.
    Completed = 2,
}

impl NonceRecordState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Uncertain => "UNCERTAIN",
            Self::Completed => "COMPLETED",
        }
    }

    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Uncertain),
            2 => Some(Self::Completed),
            _ => None,
        }
    }
}

/// Entrada durável gravada no [`DurableNonceJournal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurableNonceEntry {
    pub nonce: Digest32,
    pub proposal_hash: Digest32,
    pub state_hash: Digest32,
    pub context_id: Digest32,
    pub consumed_at_ns: i64,
    pub state: NonceRecordState,
}

/// Registro de ação em estado `UNCERTAIN` exposto para reconciliação segura (`AAE-3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UncertainActionRecord {
    pub nonce: Digest32,
    pub proposal_hash: Digest32,
    pub state_hash: Digest32,
    pub context_id: Digest32,
    pub consumed_at_ns: i64,
}

/// Contrato síncrono de persistência durável de nonces com semântica `UNCERTAIN -> COMPLETED` (`AAE-2`, `AAE-3`).
pub trait DurableNonceJournal: Send + Sync {
    /// Verifica saúde do journal (fail-closed em caso de corrupção ou handle encerrado).
    fn health_check(&self) -> Result<(), (BlockedCode, String)>;

    /// Reserva e sincroniza de forma durável (`fdatasync`) o nonce em estado `UNCERTAIN`
    /// obrigatoriamente ANTES de chamar `dispatcher.dispatch`.
    fn reserve_uncertain(&self, entry: &DurableNonceEntry) -> Result<(), String>;

    /// Registra de forma durável a transição `UNCERTAIN -> COMPLETED` após sucesso no despacho.
    fn mark_completed(&self, entry: &DurableNonceEntry) -> Result<(), String>;

    /// Reproduz todas as entradas válidas do journal (verificando integridade fail-closed).
    fn replay_entries(&self) -> Result<Vec<DurableNonceEntry>, String>;

    /// Lista todas as ações atualmente em estado `UNCERTAIN` para reconciliação.
    fn list_uncertain(&self) -> Result<Vec<UncertainActionRecord>, String>;

    /// Garante sincronização completa do journal em armazenamento durável.
    fn sync_all(&self) -> Result<(), String>;

    /// Marca o journal como indisponível (simulação de falha de dependência `AAE-5`).
    fn abort_handle(&self);
}

#[derive(Debug)]
struct SafetyPlaneState {
    plane: SafetyPlane,
    last_heartbeat_ns: i64,
}

#[inline]
fn elapsed_since_heartbeat_ms(now_ns: i64, last_heartbeat_ns: i64) -> u64 {
    let delta_ns = now_ns.saturating_sub(last_heartbeat_ns);
    if delta_ns <= 0 {
        0
    } else {
        (delta_ns as u64) / 1_000_000
    }
}

/// Wrapper sincronizado em memória em torno de `arkhe_gate::SafetyPlane`, executado
/// obrigatoriamente antes da validação de token (`AAE-4`, `CG-2`, `CG-3`, `CG-4`).
///
/// **Aviso (`CG-7`)**: Esta instância executa no mesmo processo do `arkhe-kernel` e não
/// substitui o isolamento de processo/MCU independente exigido por `CG-7` em
/// `docs/humanoid/architecture-spec-v1.md`.
pub struct EmbeddedSafetyPlane {
    inner: Mutex<SafetyPlaneState>,
}

impl Default for EmbeddedSafetyPlane {
    fn default() -> Self {
        Self::new(SafetyLimits::default())
    }
}

impl EmbeddedSafetyPlane {
    /// Cria uma `SafetyPlane` embutida com limites imutáveis (`CG-3`) e instante inicial de heartbeat `0`.
    pub fn new(limits: SafetyLimits) -> Self {
        Self::with_initial_heartbeat(limits, 0)
    }

    /// Cria uma `SafetyPlane` embutida com limites imutáveis (`CG-3`) e instante inicial explícito de heartbeat.
    pub fn with_initial_heartbeat(limits: SafetyLimits, initial_heartbeat_ns: i64) -> Self {
        Self {
            inner: Mutex::new(SafetyPlaneState {
                plane: SafetyPlane::new(limits),
                last_heartbeat_ns: initial_heartbeat_ns,
            }),
        }
    }

    /// Retorna os limites imutáveis configurados na `SafetyPlane`.
    pub fn limits(&self) -> Result<SafetyLimits, (BlockedCode, String)> {
        self.inner
            .lock()
            .map(|guard| guard.plane.limits())
            .map_err(|_| {
                (
                    BlockedCode::BlockedDependencyUnavailable,
                    "lock interno da SafetyPlane envenenado".into(),
                )
            })
    }

    /// Retorna o estágio atual do watchdog hierárquico.
    pub fn watchdog_stage(&self) -> Result<WatchdogStage, (BlockedCode, String)> {
        self.inner
            .lock()
            .map(|guard| guard.plane.stage())
            .map_err(|_| {
                (
                    BlockedCode::BlockedDependencyUnavailable,
                    "lock interno da SafetyPlane envenenado".into(),
                )
            })
    }

    /// Retorna o total de violações de autoridade (`CG-3`) rejeitadas.
    pub fn authority_violations(&self) -> Result<u64, (BlockedCode, String)> {
        self.inner
            .lock()
            .map(|guard| guard.plane.authority_violations())
            .map_err(|_| {
                (
                    BlockedCode::BlockedDependencyUnavailable,
                    "lock interno da SafetyPlane envenenado".into(),
                )
            })
    }

    /// Retorna o total de ativações de clamp registradas pela `SafetyPlane`.
    pub fn clamp_activations(&self) -> Result<u64, (BlockedCode, String)> {
        self.inner
            .lock()
            .map(|guard| guard.plane.clamp_activations())
            .map_err(|_| {
                (
                    BlockedCode::BlockedDependencyUnavailable,
                    "lock interno da SafetyPlane envenenado".into(),
                )
            })
    }

    /// Encaminha um heartbeat para a `SafetyPlane`, reiniciando o temporizador e restaurando `WatchdogStage::Nominal`.
    pub fn forward_heartbeat(&self, now_ns: i64) -> Result<WatchdogStage, (BlockedCode, String)> {
        let mut guard = self.inner.lock().map_err(|_| {
            (
                BlockedCode::BlockedDependencyUnavailable,
                "lock interno da SafetyPlane envenenado".into(),
            )
        })?;
        guard.last_heartbeat_ns = now_ns;
        match guard.plane.evaluate_command(SafetyCommand::Heartbeat, 0) {
            SafetyDecision::HeartbeatAck { stage } => Ok(stage),
            other => Err((
                BlockedCode::BlockedSafetyViolation,
                format!("resposta inesperada da SafetyPlane ao heartbeat: {other:?}"),
            )),
        }
    }

    /// Avança o watchdog hierárquico com base no tempo decorrido desde o último heartbeat.
    pub fn tick_watchdog(&self, now_ns: i64) -> Result<WatchdogStage, (BlockedCode, String)> {
        let mut guard = self.inner.lock().map_err(|_| {
            (
                BlockedCode::BlockedDependencyUnavailable,
                "lock interno da SafetyPlane envenenado".into(),
            )
        })?;
        let elapsed_ms = elapsed_since_heartbeat_ms(now_ns, guard.last_heartbeat_ns);
        Ok(guard.plane.tick_watchdog(elapsed_ms))
    }

    /// Avalia comandos administrativos ou de controle diretamente na `SafetyPlane`.
    ///
    /// Preserva a imutabilidade `CG-3`: qualquer tentativa de `DisableSafetyPlane` ou
    /// `ModifyLimits` é sempre rejeitada com `REJECTED_AUTHORITY_VIOLATION`.
    pub fn evaluate_control_command(
        &self,
        cmd: SafetyCommand,
        now_ns: i64,
    ) -> Result<SafetyDecision, (BlockedCode, String)> {
        let mut guard = self.inner.lock().map_err(|_| {
            (
                BlockedCode::BlockedDependencyUnavailable,
                "lock interno da SafetyPlane envenenado".into(),
            )
        })?;
        if matches!(cmd, SafetyCommand::Heartbeat) {
            guard.last_heartbeat_ns = now_ns;
            return Ok(guard.plane.evaluate_command(cmd, 0));
        }
        let elapsed_ms = elapsed_since_heartbeat_ms(now_ns, guard.last_heartbeat_ns);
        Ok(guard.plane.evaluate_command(cmd, elapsed_ms))
    }

    /// Aplica clamps físicos de torque, velocidade e posição e avalia `WatchdogStage` antes do token.
    pub fn enforce(
        &self,
        proposal: &ActionProposal,
        now_ns: i64,
    ) -> Result<SafeActuatorCommand, (BlockedCode, String)> {
        if proposal.actuator_id.trim().is_empty() {
            return Err((
                BlockedCode::BlockedSafetyViolation,
                "identificador de atuador vazio".into(),
            ));
        }
        let mut guard = self.inner.lock().map_err(|_| {
            (
                BlockedCode::BlockedDependencyUnavailable,
                "lock interno da SafetyPlane envenenado".into(),
            )
        })?;
        let elapsed_ms = elapsed_since_heartbeat_ms(now_ns, guard.last_heartbeat_ns);
        let decision = guard.plane.evaluate_command(
            SafetyCommand::Actuate {
                torque_nm: proposal.requested_torque_nm,
                velocity_radps: proposal.requested_velocity_radps,
                position_rad: proposal.requested_position_rad,
            },
            elapsed_ms,
        );
        drop(guard);

        match decision {
            SafetyDecision::Clamped {
                torque_nm,
                velocity_radps,
                position_rad,
                stage,
            } => {
                let (applied_torque_nm, applied_velocity_radps, applied_position_rad) =
                    if stage == WatchdogStage::DeEnergized {
                        (0.0, 0.0, 0.0)
                    } else {
                        (torque_nm, velocity_radps, position_rad)
                    };
                let clamped = applied_torque_nm != proposal.requested_torque_nm
                    || applied_velocity_radps != proposal.requested_velocity_radps
                    || applied_position_rad != proposal.requested_position_rad;
                Ok(SafeActuatorCommand {
                    actuator_id: proposal.actuator_id.clone(),
                    proposal_hash: proposal.proposal_hash,
                    nonce: proposal.nonce,
                    context_id: proposal.context_id,
                    requested_torque_nm: proposal.requested_torque_nm,
                    applied_torque_nm,
                    requested_velocity_radps: proposal.requested_velocity_radps,
                    applied_velocity_radps,
                    requested_position_rad: proposal.requested_position_rad,
                    applied_position_rad,
                    clamped,
                    watchdog_stage: stage,
                    payload: proposal.payload.clone(),
                })
            }
            SafetyDecision::Rejected { code, .. } => {
                Err((BlockedCode::BlockedSafetyViolation, code.to_owned()))
            }
            SafetyDecision::HeartbeatAck { .. } => Err((
                BlockedCode::BlockedSafetyViolation,
                "decisão inesperada de heartbeat durante atuação".into(),
            )),
        }
    }
}

mod serde_sig64 {
    use serde::de::{Error as DeError, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Sig64Visitor;

        impl<'de> Visitor<'de> for Sig64Visitor {
            type Value = [u8; 64];

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("64 bytes de assinatura Ed25519")
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
            where
                E: DeError,
            {
                v.try_into()
                    .map_err(|_| E::invalid_length(v.len(), &"64 bytes"))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut out = [0u8; 64];
                for (idx, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| A::Error::invalid_length(idx, &"64 bytes"))?;
                }
                Ok(out)
            }
        }

        deserializer.deserialize_bytes(Sig64Visitor)
    }
}

/// Token criptográfico Ed25519 vinculado à tupla `(proposal_hash, state_hash, nonce, context_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationToken {
    pub proposal_hash: Digest32,
    pub state_hash: Digest32,
    pub nonce: Digest32,
    pub context_id: Digest32,
    pub expires_at_ns: i64,
    /// Assinatura Ed25519 de 64 bytes sobre o vínculo canônico da ação e expiração.
    #[serde(with = "serde_sig64")]
    pub signature: [u8; 64],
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

/// Constrói o payload canônico assinado pelo token Ed25519 sem alocação no heap.
pub fn compute_token_signing_payload(
    binding: Digest32,
    expires_at_ns: i64,
) -> [u8; AAE_TOKEN_SIGNING_PAYLOAD_LEN] {
    let mut buf = [0u8; AAE_TOKEN_SIGNING_PAYLOAD_LEN];
    let domain_len = AAE_TOKEN_SIGNATURE_DOMAIN.len();
    buf[..domain_len].copy_from_slice(AAE_TOKEN_SIGNATURE_DOMAIN);
    buf[domain_len..domain_len + 32].copy_from_slice(&binding.0);
    buf[domain_len + 32..].copy_from_slice(&expires_at_ns.to_le_bytes());
    buf
}

/// Assina um [`AuthorizationToken`] Ed25519 vinculado à tupla `(proposal_hash, state_hash, nonce, context_id)`.
pub fn sign_authorization_token(
    signing_key: &SigningKey,
    proposal_hash: Digest32,
    state_hash: Digest32,
    nonce: Digest32,
    context_id: Digest32,
    expires_at_ns: i64,
) -> AuthorizationToken {
    let binding = compute_action_binding(proposal_hash, state_hash, nonce, context_id);
    let payload = compute_token_signing_payload(binding, expires_at_ns);
    let signature = signing_key.sign(&payload).to_bytes();
    AuthorizationToken {
        proposal_hash,
        state_hash,
        nonce,
        context_id,
        expires_at_ns,
        signature,
    }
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

    /// Valida a assinatura criptográfica Ed25519 do token sobre o vínculo canônico da ação.
    fn verify_token_signature(
        &self,
        token: &AuthorizationToken,
    ) -> Result<(), AuthorizationStoreError>;
}

/// Implementação concorrente em memória de [`AuthorizationStore`] com verificação
/// estrita Ed25519 (`ed25519-dalek`) sobre o vínculo canônico da ação e controle
/// explícito de saúde para testes fail-closed (`AAE-1`, `AAE-4`, `AAE-5`).
pub struct Ed25519AuthorizationStore {
    verifying_key: VerifyingKey,
    healthy: AtomicBool,
}

impl Ed25519AuthorizationStore {
    /// Cria o store a partir da chave pública Ed25519 autorizada.
    pub fn new(verifying_key: VerifyingKey) -> Self {
        Self {
            verifying_key,
            healthy: AtomicBool::new(true),
        }
    }

    /// Cria o store a partir dos 32 bytes codificados da chave pública Ed25519.
    pub fn from_public_key_bytes(bytes: &[u8; 32]) -> Result<Self, AuthorizationStoreError> {
        let verifying_key = VerifyingKey::from_bytes(bytes).map_err(|_| {
            AuthorizationStoreError::InvalidToken("chave pública Ed25519 inválida".into())
        })?;
        Ok(Self::new(verifying_key))
    }

    /// Cria o store extraindo apenas a chave pública de verificação de um `SigningKey`.
    pub fn from_signing_key(signing_key: &SigningKey) -> Self {
        Self::new(signing_key.verifying_key())
    }

    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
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
            Err("authorization_store indisponível ou corrompido".into())
        }
    }

    fn verify_token_signature(
        &self,
        token: &AuthorizationToken,
    ) -> Result<(), AuthorizationStoreError> {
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
        let payload = compute_token_signing_payload(binding, token.expires_at_ns);
        let signature = Signature::from_bytes(&token.signature);
        self.verifying_key
            .verify_strict(&payload, &signature)
            .map_err(|_| {
                AuthorizationStoreError::InvalidToken("assinatura Ed25519 do token inválida".into())
            })
    }
}

/// Interface de despacho para o atuador após aprovação em todas as barreiras.
pub trait ActuatorDispatcher: Send + Sync {
    fn dispatch(&self, command: &SafeActuatorCommand) -> Result<Vec<u8>, String>;
}

/// Despachante de produção para o barramento EtherCAT de 33 DOF via [`NonBlockingBusMailbox`].
///
/// Traduz cada [`SafeActuatorCommand`] já validado pela `SafetyPlane` em uma atualização
/// de [`JointCommand`] na caixa postal sem bloqueio consumida pelo `EtherCatMaster`.
#[cfg(feature = "ethercat-dispatch")]
pub struct EtherCatMailboxDispatcher {
    mailbox: NonBlockingBusMailbox,
    pending_frame: Mutex<[JointCommand; DOF_COUNT]>,
    default_mode: OperationMode,
}

#[cfg(feature = "ethercat-dispatch")]
impl EtherCatMailboxDispatcher {
    /// Cria um despachante EtherCAT operando em modo `CyclicSynchronousPosition`.
    pub fn new(mailbox: NonBlockingBusMailbox) -> Self {
        Self::with_mode(mailbox, OperationMode::CyclicSynchronousPosition)
    }

    /// Cria um despachante EtherCAT com o modo de operação CiA 402 especificado.
    pub fn with_mode(mailbox: NonBlockingBusMailbox, default_mode: OperationMode) -> Self {
        Self {
            mailbox,
            pending_frame: Mutex::new([JointCommand::default(); DOF_COUNT]),
            default_mode,
        }
    }

    /// Retorna referência à caixa postal compartilhada com o `EtherCatMaster`.
    pub fn mailbox(&self) -> &NonBlockingBusMailbox {
        &self.mailbox
    }

    /// Retorna cópia do último quadro de 33 comandos publicado na caixa postal.
    pub fn last_frame(&self) -> Result<[JointCommand; DOF_COUNT], String> {
        self.pending_frame
            .lock()
            .map(|guard| *guard)
            .map_err(|_| "quadro pendente EtherCAT envenenado".to_owned())
    }

    fn resolve_joint(actuator_id: &str) -> Result<JointId, String> {
        JointId::ALL
            .iter()
            .copied()
            .find(|joint| joint.name() == actuator_id)
            .ok_or_else(|| format!("junta EtherCAT desconhecida: {actuator_id}"))
    }
}

#[cfg(feature = "ethercat-dispatch")]
impl ActuatorDispatcher for EtherCatMailboxDispatcher {
    fn dispatch(&self, command: &SafeActuatorCommand) -> Result<Vec<u8>, String> {
        let joint = Self::resolve_joint(&command.actuator_id)?;
        let joint_cmd = if command.watchdog_stage == WatchdogStage::DeEnergized {
            JointCommand {
                target_position_rad: 0.0,
                target_velocity_rad_s: 0.0,
                target_torque_nm: 0.0,
                mode: self.default_mode,
            }
        } else {
            JointCommand {
                target_position_rad: command.applied_position_rad as f32,
                target_velocity_rad_s: command.applied_velocity_radps as f32,
                target_torque_nm: command.applied_torque_nm as f32,
                mode: self.default_mode,
            }
        };

        let mut frame = self
            .pending_frame
            .lock()
            .map_err(|_| "quadro pendente EtherCAT envenenado".to_owned())?;
        frame[joint.index()] = joint_cmd;
        if !self.mailbox.try_publish_commands(&frame) {
            return Err("caixa postal EtherCAT ocupada ou indisponível".to_owned());
        }
        Ok(vec![joint.index() as u8])
    }
}

/// Recibo emitido exclusivamente quando uma ação é aprovada e despachada.
#[derive(Debug, Clone, PartialEq)]
pub struct ExecutionReceipt {
    pub binding: Digest32,
    pub requested_torque_nm: f64,
    pub applied_torque_nm: f64,
    pub applied_velocity_radps: f64,
    pub applied_position_rad: f64,
    pub clamped: bool,
    pub watchdog_stage: WatchdogStage,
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
pub struct AuthorizedActionExecutor<A: AuthorizationStore, D: ActuatorDispatcher> {
    safety_plane: EmbeddedSafetyPlane,
    authorization_store: A,
    dispatcher: D,
    nonce_shards: [Mutex<HashSet<Digest32>>; NONCE_SHARDS],
    wal_tx: mpsc::Sender<WalCommand>,
    wal_worker: Mutex<Option<JoinHandle<()>>>,
    nonce_db_healthy: Arc<AtomicBool>,
    kill_switch_state: Arc<AtomicU8>,
    nonce_db_path: PathBuf,
}

impl<A: AuthorizationStore, D: ActuatorDispatcher> AuthorizedActionExecutor<A, D> {
    /// Construtor conservador fail-closed (`InitialKillSwitchMode::Halted`).
    pub fn open_halted(
        nonce_db_path: impl Into<PathBuf>,
        safety_plane: EmbeddedSafetyPlane,
        authorization_store: A,
        dispatcher: D,
    ) -> Result<Self, String> {
        Self::open(
            HybridNonceWalConfig::halted(nonce_db_path),
            safety_plane,
            authorization_store,
            dispatcher,
        )
    }

    /// Abre o executor hidratando a tabela concorrente em memória a partir de `nonce_db_path`.
    pub fn open(
        config: HybridNonceWalConfig,
        safety_plane: EmbeddedSafetyPlane,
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
            safety_plane,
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

    pub fn safety_plane(&self) -> &EmbeddedSafetyPlane {
        &self.safety_plane
    }

    /// Encaminha um heartbeat para a `SafetyPlane` embutida, atualizando seu temporizador.
    pub fn forward_heartbeat(&self, now_ns: i64) -> Result<WatchdogStage, (BlockedCode, String)> {
        self.safety_plane.forward_heartbeat(now_ns)
    }

    /// Atualiza o temporizador do watchdog da `SafetyPlane` embutida sem enviar heartbeat.
    pub fn tick_safety_watchdog(
        &self,
        now_ns: i64,
    ) -> Result<WatchdogStage, (BlockedCode, String)> {
        self.safety_plane.tick_watchdog(now_ns)
    }

    /// Retorna o estágio atual do watchdog da `SafetyPlane` embutida.
    pub fn watchdog_stage(&self) -> Result<WatchdogStage, (BlockedCode, String)> {
        self.safety_plane.watchdog_stage()
    }

    /// Avalia comandos de controle na `SafetyPlane` embutida (rejeitando `DisableSafetyPlane` e
    /// `ModifyLimits` com `REJECTED_AUTHORITY_VIOLATION` conforme `CG-3`).
    pub fn evaluate_safety_command(
        &self,
        cmd: SafetyCommand,
        now_ns: i64,
    ) -> Result<SafetyDecision, (BlockedCode, String)> {
        self.safety_plane.evaluate_control_command(cmd, now_ns)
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

        // Etapa 1: EmbeddedSafetyPlane executada OBRIGATORIAMENTE antes da validação de token (AAE-4).
        let safe_command = match self.safety_plane.enforce(proposal, now_ns) {
            Ok(cmd) => cmd,
            Err((code, reason)) => {
                return ExecutionDecision::Blocked { code, reason };
            }
        };

        // Etapa 2: Validação criptográfica Ed25519 do token e vínculo com state_hash (AAE-1).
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

        if let Err(err) = self.authorization_store.verify_token_signature(token) {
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

        // Etapa 4: Despacho do comando já limitado pela SafetyPlane.
        match self.dispatcher.dispatch(&safe_command) {
            Ok(actuator_response) => ExecutionDecision::Approved(ExecutionReceipt {
                binding,
                requested_torque_nm: safe_command.requested_torque_nm,
                applied_torque_nm: safe_command.applied_torque_nm,
                applied_velocity_radps: safe_command.applied_velocity_radps,
                applied_position_rad: safe_command.applied_position_rad,
                clamped: safe_command.clamped,
                watchdog_stage: safe_command.watchdog_stage,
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

impl<A: AuthorizationStore, D: ActuatorDispatcher> Drop for AuthorizedActionExecutor<A, D> {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[cfg(test)]
mod contract_tests {
    use super::*;
    use std::collections::BTreeMap;

    struct DeEnergizedStubSafetyClient;

    impl SafetyPlaneClient for DeEnergizedStubSafetyClient {
        fn health_check(&self) -> Result<(), (BlockedCode, String)> {
            Ok(())
        }

        fn limits(&self) -> Result<SafetyLimits, (BlockedCode, String)> {
            Ok(SafetyLimits::default())
        }

        fn watchdog_stage(&self) -> Result<WatchdogStage, (BlockedCode, String)> {
            Ok(WatchdogStage::DeEnergized)
        }

        fn authority_violations(&self) -> Result<u64, (BlockedCode, String)> {
            Ok(0)
        }

        fn clamp_activations(&self) -> Result<u64, (BlockedCode, String)> {
            Ok(0)
        }

        fn forward_heartbeat(&self, _now_ns: i64) -> Result<WatchdogStage, (BlockedCode, String)> {
            Ok(WatchdogStage::Nominal)
        }

        fn tick_watchdog(&self, _now_ns: i64) -> Result<WatchdogStage, (BlockedCode, String)> {
            Ok(WatchdogStage::DeEnergized)
        }

        fn evaluate_control_command(
            &self,
            _cmd: SafetyCommand,
            _now_ns: i64,
        ) -> Result<SafetyDecision, (BlockedCode, String)> {
            Ok(SafetyDecision::Rejected {
                code: REJECTED_AUTHORITY_VIOLATION,
                reason: SafetyRejection::RejectedAuthorityViolation,
            })
        }

        fn enforce(
            &self,
            _proposal: &ActionProposal,
            _now_ns: i64,
        ) -> Result<SafeActuatorCommand, (BlockedCode, String)> {
            Err((
                BlockedCode::BlockedSafetyViolation,
                "WatchdogStage::DeEnergized bloqueia atuação".into(),
            ))
        }
    }

    struct InMemoryContractJournal {
        entries: Mutex<BTreeMap<[u8; 32], DurableNonceEntry>>,
        healthy: AtomicBool,
    }

    impl InMemoryContractJournal {
        fn new() -> Self {
            Self {
                entries: Mutex::new(BTreeMap::new()),
                healthy: AtomicBool::new(true),
            }
        }
    }

    impl DurableNonceJournal for InMemoryContractJournal {
        fn health_check(&self) -> Result<(), (BlockedCode, String)> {
            if self.healthy.load(Ordering::Acquire) {
                Ok(())
            } else {
                Err((
                    BlockedCode::BlockedDependencyUnavailable,
                    "journal indisponível".into(),
                ))
            }
        }

        fn reserve_uncertain(&self, entry: &DurableNonceEntry) -> Result<(), String> {
            let mut guard = self.entries.lock().map_err(|_| "lock envenenado".to_owned())?;
            if guard.contains_key(&entry.nonce.0) {
                return Err("nonce duplicado no journal".into());
            }
            let mut rec = *entry;
            rec.state = NonceRecordState::Uncertain;
            guard.insert(rec.nonce.0, rec);
            Ok(())
        }

        fn mark_completed(&self, entry: &DurableNonceEntry) -> Result<(), String> {
            let mut guard = self.entries.lock().map_err(|_| "lock envenenado".to_owned())?;
            let slot = guard
                .get_mut(&entry.nonce.0)
                .ok_or_else(|| "nonce não reservado".to_owned())?;
            slot.state = NonceRecordState::Completed;
            Ok(())
        }

        fn replay_entries(&self) -> Result<Vec<DurableNonceEntry>, String> {
            let guard = self.entries.lock().map_err(|_| "lock envenenado".to_owned())?;
            Ok(guard.values().copied().collect())
        }

        fn list_uncertain(&self) -> Result<Vec<UncertainActionRecord>, String> {
            let guard = self.entries.lock().map_err(|_| "lock envenenado".to_owned())?;
            Ok(guard
                .values()
                .filter(|e| e.state == NonceRecordState::Uncertain)
                .map(|e| UncertainActionRecord {
                    nonce: e.nonce,
                    proposal_hash: e.proposal_hash,
                    state_hash: e.state_hash,
                    context_id: e.context_id,
                    consumed_at_ns: e.consumed_at_ns,
                })
                .collect())
        }

        fn sync_all(&self) -> Result<(), String> {
            Ok(())
        }

        fn abort_handle(&self) {
            self.healthy.store(false, Ordering::Release);
        }
    }

    #[test]
    fn contract_safety_plane_client_blocks_de_energized_with_safety_violation() {
        let client: &dyn SafetyPlaneClient = &DeEnergizedStubSafetyClient;
        let proposal = ActionProposal {
            actuator_id: "left_hip_pitch".into(),
            proposal_hash: Digest32([1u8; 32]),
            nonce: Digest32([2u8; 32]),
            context_id: Digest32([3u8; 32]),
            requested_torque_nm: 10.0,
            requested_velocity_radps: 1.0,
            requested_position_rad: 0.1,
            payload: Vec::new(),
        };
        assert_eq!(client.watchdog_stage().unwrap(), WatchdogStage::DeEnergized);
        let err = client
            .enforce(&proposal, 2_500_000_000)
            .expect_err("DeEnergized deve retornar BlockedSafetyViolation");
        assert_eq!(err.0, BlockedCode::BlockedSafetyViolation);
    }

    #[test]
    fn contract_durable_nonce_journal_preserves_uncertain_and_transitions_to_completed() {
        let journal: &dyn DurableNonceJournal = &InMemoryContractJournal::new();
        let uncertain_entry = DurableNonceEntry {
            nonce: Digest32([0xA1; 32]),
            proposal_hash: Digest32([0xB1; 32]),
            state_hash: Digest32([0xC1; 32]),
            context_id: Digest32([0xD1; 32]),
            consumed_at_ns: 1_000,
            state: NonceRecordState::Uncertain,
        };
        let completed_entry = DurableNonceEntry {
            nonce: Digest32([0xA2; 32]),
            proposal_hash: Digest32([0xB2; 32]),
            state_hash: Digest32([0xC2; 32]),
            context_id: Digest32([0xD2; 32]),
            consumed_at_ns: 2_000,
            state: NonceRecordState::Uncertain,
        };

        journal.reserve_uncertain(&uncertain_entry).unwrap();
        journal.reserve_uncertain(&completed_entry).unwrap();
        journal.mark_completed(&completed_entry).unwrap();

        let uncertain = journal.list_uncertain().unwrap();
        assert_eq!(uncertain.len(), 1);
        assert_eq!(uncertain[0].nonce, uncertain_entry.nonce);

        let replayed = journal.replay_entries().unwrap();
        assert_eq!(replayed.len(), 2);
    }
}
