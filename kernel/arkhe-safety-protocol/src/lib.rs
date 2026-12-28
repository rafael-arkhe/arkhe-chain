#![deny(unused_must_use)]
//! Protocolo IPC canônico de contenção e plano de segurança da Arkhe (`CG-1..CG-7`).
//!
//! Define o envelope JSON delimitado por nova linha (`\n`), os comandos unificados
//! (`status`, `heartbeat`, `pre_dispatch`, `post_execution`, `actuator_command`,
//! `check_capability`, `trigger_e_stop`, `operator_reset`), o recibo assinado
//! [`CanonicalSafetyReceipt`] (Ed25519 + encadeamento BLAKE3) e as atualizações
//! assinadas de heartbeat on-chain ([`SignedHeartbeatUpdate`]).

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{
    de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor},
    Deserialize, Serialize,
};
use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::{BufRead, Read};
use std::path::Path;
use thiserror::Error;

/// Versão canônica do protocolo de segurança IPC.
pub const SAFETY_PROTOCOL_VERSION: u32 = 1;

/// Separador de domínio BLAKE3 para [`CanonicalSafetyReceipt`].
pub const CANONICAL_SAFETY_RECEIPT_DOMAIN: &[u8] = b"ARKHE:SAFETY:CANONICAL_RECEIPT:v1\0";

/// Separador de domínio BLAKE3 para [`SignedHeartbeatUpdate`].
pub const SIGNED_HEARTBEAT_UPDATE_DOMAIN: &[u8] = b"ARKHE:SAFETY:HEARTBEAT_UPDATE:v1\0";

/// Hash gênesis (32 bytes nulos em hex) para o primeiro recibo da cadeia BLAKE3.
pub const GENESIS_RECEIPT_HASH_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Limite máximo de bytes por linha JSON canônica no transporte Unix domain socket.
pub const MAX_CANONICAL_LINE_BYTES: usize = 1024 * 1024;

/// Caminho padrão do socket Unix do daemon canônico `arkhe-safety-daemon`.
pub const DEFAULT_SAFETY_DAEMON_SOCKET: &str = "/tmp/arkhe-safety-daemon.sock";

/// Variável de ambiente canônica para o caminho do socket Unix do daemon de segurança.
pub const SAFETY_DAEMON_SOCKET_ENV: &str = "ARKHE_SAFETY_DAEMON_SOCKET";

/// Quantidade nominal de graus de liberdade (DOFs) do anel EtherCAT superior.
pub const ETHERCAT_UPPER_DOF_COUNT: u8 = 18;

/// Quantidade nominal de graus de liberdade (DOFs) do anel EtherCAT inferior.
pub const ETHERCAT_LOWER_DOF_COUNT: u8 = 15;

/// Orçamento máximo de tempo de ciclo do barramento EtherCAT em 1 kHz (em microssegundos).
pub const ETHERCAT_MAX_CYCLE_TIME_US: u64 = 1_000;

/// Erros fail-closed de serialização, enquadramento ou verificação criptográfica do protocolo.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtocolError {
    #[error("payload JSON excede o limite de {max} bytes (recebido {actual})")]
    FrameTooLarge { actual: usize, max: usize },
    #[error("linha JSON canônica vazia")]
    EmptyFrame,
    #[error("falha de serialização/desserialização JSON: {0}")]
    Json(String),
    #[error("chave JSON duplicada detectada: {0}")]
    DuplicateJsonKey(String),
    #[error("digest BLAKE3 do recibo não corresponde aos campos canônicos")]
    DigestMismatch,
    #[error("chave pública verificadora divergente")]
    VerifyingKeyMismatch,
    #[error("assinatura Ed25519 inválida: {0}")]
    InvalidSignature(String),
    #[error("cadeia de recibos BLAKE3 quebrada no índice {index}: esperado {expected}, recebido {actual}")]
    BrokenReceiptChain {
        index: usize,
        expected: String,
        actual: String,
    },
    #[error("sequência de recibos não monotônica no índice {index}: esperado {expected}, recebido {actual}")]
    SequenceMismatch {
        index: usize,
        expected: u64,
        actual: u64,
    },
    #[error("atualização de heartbeat on-chain inválida: {0}")]
    InvalidHeartbeatUpdate(String),
    #[error("regressão de relógio monotônico detectada: anterior={previous_ns} ns > atual={current_ns} ns")]
    ClockFault { previous_ns: u64, current_ns: u64 },
}

/// Erros fail-closed de leitura limitada de arquivos e linhas (`O(min(M, MAX))`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BoundedIoError {
    #[error("falha de I/O ao ler entrada limitada: {0}")]
    Io(String),
    #[error("entrada excede o limite máximo permitido de {max_bytes} bytes")]
    LimitExceeded { max_bytes: u64 },
    #[error("entrada não contém UTF-8 válido: {0}")]
    InvalidUtf8(String),
}

/// Lê um arquivo UTF-8 em disco com teto rígido de `max_bytes` (`O(min(M, max_bytes))`).
///
/// Falha fechado com [`BoundedIoError::LimitExceeded`] antes de alocar além do teto
/// (validando tanto o tamanho reportado em metadados quanto os bytes efetivamente lidos
/// via [`Read::take`], protegendo contra arquivos crescentes ou FIFOs).
pub fn read_bounded_file_to_string(path: &Path, max_bytes: u64) -> Result<String, BoundedIoError> {
    let file = File::open(path).map_err(|e| BoundedIoError::Io(e.to_string()))?;
    let mut initial_cap = 0usize;
    if let Ok(meta) = file.metadata() {
        if meta.len() > max_bytes {
            return Err(BoundedIoError::LimitExceeded { max_bytes });
        }
        initial_cap = meta.len().min(64 * 1024) as usize;
    }

    let mut buf = Vec::with_capacity(initial_cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| BoundedIoError::Io(e.to_string()))?;

    if (buf.len() as u64) > max_bytes {
        return Err(BoundedIoError::LimitExceeded { max_bytes });
    }

    String::from_utf8(buf).map_err(|e| BoundedIoError::InvalidUtf8(e.to_string()))
}

/// Lê uma única linha UTF-8 delimitada por `\n` (ou EOF) reutilizando `buf`, com teto
/// rígido de `max_bytes` bytes por linha (`O(min(M, max_bytes))` em tempo e espaço).
///
/// - Retorna `Ok(None)` ao atingir EOF (0 bytes lidos).
/// - Retorna `Err(BoundedIoError::LimitExceeded)` imediatamente caso a linha ultrapasse
///   `max_bytes` (inclusive quando não houver delimitador `\n`), limpando `buf`.
/// - Remove o terminador `\n` (e `\r\n`) final de forma compatível com `BufRead::lines()`.
pub fn read_bounded_line<'a>(
    reader: &mut impl BufRead,
    buf: &'a mut Vec<u8>,
    max_bytes: usize,
) -> Result<Option<&'a str>, BoundedIoError> {
    buf.clear();
    let limit = (max_bytes as u64).saturating_add(1);
    let read_bytes = reader
        .take(limit)
        .read_until(b'\n', buf)
        .map_err(|e| BoundedIoError::Io(e.to_string()))?;

    if read_bytes == 0 {
        return Ok(None);
    }

    if read_bytes > max_bytes {
        buf.clear();
        return Err(BoundedIoError::LimitExceeded {
            max_bytes: max_bytes as u64,
        });
    }

    if buf.ends_with(b"\n") {
        buf.pop();
        if buf.ends_with(b"\r") {
            buf.pop();
        }
    }

    std::str::from_utf8(buf)
        .map(Some)
        .map_err(|e| BoundedIoError::InvalidUtf8(e.to_string()))
}

/// Carimbo de tempo estritamente monotônico em nanossegundos (`CLOCK_MONOTONIC` / `Instant`).
///
/// Substitui inteiros brutos (`u64`/`i64`) em janelas temporais de watchdog e não
/// implementa conversões a partir de `std::time::SystemTime` (sujeito a saltos NTP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MonotonicTimestampNs(u64);

impl MonotonicTimestampNs {
    /// Constrói um timestamp monotônico explícito em nanossegundos.
    #[must_use]
    pub const fn from_nanos(nanos: u64) -> Self {
        Self(nanos)
    }

    /// Constrói um timestamp monotônico explícito a partir de milissegundos.
    #[must_use]
    pub const fn from_millis(millis: u64) -> Self {
        Self(millis.saturating_mul(1_000_000))
    }

    /// Retorna o valor interno em nanossegundos monotônicos.
    #[must_use]
    pub const fn as_nanos(self) -> u64 {
        self.0
    }

    /// Deriva um timestamp monotônico a partir de um [`std::time::Instant`] relativo à `origin`.
    ///
    /// Falha fechado com [`ProtocolError::ClockFault`] caso `instant` seja anterior a `origin`.
    pub fn from_instant_since(
        origin: std::time::Instant,
        instant: std::time::Instant,
    ) -> Result<Self, ProtocolError> {
        match instant.checked_duration_since(origin) {
            Some(elapsed) => Ok(Self(elapsed.as_nanos().min(u64::MAX as u128) as u64)),
            None => {
                let regression_ns = origin
                    .saturating_duration_since(instant)
                    .as_nanos()
                    .min(u64::MAX as u128) as u64;
                Err(ProtocolError::ClockFault {
                    previous_ns: regression_ns.max(1),
                    current_ns: 0,
                })
            }
        }
    }

    /// Calcula o intervalo monotônico decorrido em nanossegundos até `current`.
    pub fn checked_elapsed_ns(self, current: Self) -> Result<u64, ProtocolError> {
        checked_elapsed_ns(self, current)
    }

    /// Calcula o intervalo monotônico decorrido em milissegundos até `current`.
    pub fn checked_elapsed_ms(self, current: Self) -> Result<u64, ProtocolError> {
        checked_elapsed_ms(self, current)
    }
}

/// Calcula o delta monotônico em nanossegundos entre `previous` e `current`.
///
/// Falha fechado com [`ProtocolError::ClockFault`] caso `current < previous`.
///
/// # Exemplos (`compile_fail`)
///
/// Passar `std::time::SystemTime` (sujeito a saltos NTP) falha em tempo de compilação:
///
/// ```compile_fail
/// use arkhe_safety_protocol::{checked_elapsed_ns, MonotonicTimestampNs};
/// use std::time::SystemTime;
///
/// let previous = MonotonicTimestampNs::from_nanos(1_000_000);
/// let wall_clock = SystemTime::now();
/// let _ = checked_elapsed_ns(previous, wall_clock);
/// ```
///
/// Passar um `u64` bruto sem o newtype [`MonotonicTimestampNs`] falha em tempo de compilação:
///
/// ```compile_fail
/// use arkhe_safety_protocol::{checked_elapsed_ns, MonotonicTimestampNs};
///
/// let previous = MonotonicTimestampNs::from_nanos(1_000_000);
/// let _ = checked_elapsed_ns(previous, 2_000_000u64);
/// ```
#[must_use = "resultado de delta monotônico não deve ser descartado silenciosamente"]
pub fn checked_elapsed_ns(
    previous: MonotonicTimestampNs,
    current: MonotonicTimestampNs,
) -> Result<u64, ProtocolError> {
    current
        .as_nanos()
        .checked_sub(previous.as_nanos())
        .ok_or(ProtocolError::ClockFault {
            previous_ns: previous.as_nanos(),
            current_ns: current.as_nanos(),
        })
}

/// Calcula o delta monotônico em milissegundos entre `previous` e `current`.
///
/// Falha fechado com [`ProtocolError::ClockFault`] caso `current < previous`.
#[must_use = "resultado de delta monotônico não deve ser descartado silenciosamente"]
pub fn checked_elapsed_ms(
    previous: MonotonicTimestampNs,
    current: MonotonicTimestampNs,
) -> Result<u64, ProtocolError> {
    checked_elapsed_ns(previous, current).map(|elapsed_ns| elapsed_ns / 1_000_000)
}

/// Estado qualitativo de 4 estágios do E-stop (`CG-5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SafetyEStopState {
    Nominal,
    ActiveStop,
    StablePosture,
    DeEnergized,
}

impl SafetyEStopState {
    #[must_use]
    pub const fn allows_actuation(self) -> bool {
        matches!(self, Self::Nominal)
    }
}

/// Limiar de supervisão de tick do watchdog monotônico (`10 ms`, `CG-4`).
pub const WATCHDOG_TICK_WARNING_NS: u64 = 10_000_000;

/// Limiar de escalonamento para parada ativa do watchdog monotônico (`500 ms`, `CG-4`).
pub const WATCHDOG_ACTIVE_STOP_NS: u64 = 500_000_000;

/// Limiar de desenergização certificada do watchdog monotônico (`2 s`, `CG-4`).
pub const WATCHDOG_DE_ENERGIZED_NS: u64 = 2_000_000_000;

/// Nível do watchdog hierárquico monotônico (`CG-4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SafetyWatchdogLevel {
    Healthy,
    TickWarning,
    ActiveStopEscalated,
    CertifiedDeEnergized,
    ClockFault,
}

impl SafetyWatchdogLevel {
    /// Avalia uma janela temporal monotônica entre `previous` e `current`.
    ///
    /// Falha fechado com [`SafetyWatchdogLevel::ClockFault`] em qualquer regressão
    /// temporal (`current < previous`), impedindo que saltos negativos mascarem timeouts.
    #[must_use = "avaliação de janela do watchdog não deve ser descartada silenciosamente"]
    pub fn evaluate_window(previous: MonotonicTimestampNs, current: MonotonicTimestampNs) -> Self {
        match checked_elapsed_ns(previous, current) {
            Err(_) => Self::ClockFault,
            Ok(elapsed_ns) if elapsed_ns >= WATCHDOG_DE_ENERGIZED_NS => Self::CertifiedDeEnergized,
            Ok(elapsed_ns) if elapsed_ns >= WATCHDOG_ACTIVE_STOP_NS => Self::ActiveStopEscalated,
            Ok(elapsed_ns) if elapsed_ns >= WATCHDOG_TICK_WARNING_NS => Self::TickWarning,
            Ok(_) => Self::Healthy,
        }
    }

    /// Retorna `true` quando o nível indica falha de monotonicidade do relógio.
    #[must_use]
    pub const fn is_clock_fault(self) -> bool {
        matches!(self, Self::ClockFault)
    }
}

/// Estado da topologia física do anel redundante EtherCAT de 18/15 DOFs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EtherCatRingTopologyState {
    /// Anel redundante fechado e íntegro nas duas portas.
    ClosedRing,
    /// Corte único detectado: tráfego bidirecional ativo mantendo todos os DOFs alcançáveis com alerta.
    SingleCutDegraded,
    /// Corte duplo ou perda de segmento que isola escravos: requer transição fail-closed.
    DoubleCutFault,
}

/// Contrato unificado de diagnóstico de topologia e latência do anel EtherCAT (18/15 DOFs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EtherCatRingDiagnostics {
    pub topology_state: EtherCatRingTopologyState,
    pub upper_dof: u8,
    pub lower_dof: u8,
    pub cycle_time_us: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert: Option<String>,
}

impl EtherCatRingDiagnostics {
    /// Avalia a topologia e o envelope de latência de 1 kHz do anel EtherCAT de forma fail-closed.
    ///
    /// - Mantém [`SafetyEStopState::Nominal`] em [`EtherCatRingTopologyState::ClosedRing`] e em
    ///   [`EtherCatRingTopologyState::SingleCutDegraded`] quando `upper_dof == 18`, `lower_dof == 15`
    ///   e `cycle_time_us <= 1000`.
    /// - Transiciona fail-closed para [`SafetyEStopState::DeEnergized`] em
    ///   [`EtherCatRingTopologyState::DoubleCutFault`], estouro de latência (`cycle_time_us > 1000`)
    ///   ou perda de DOFs em qualquer um dos dois anéis.
    #[must_use = "avaliação de falha do anel EtherCAT não deve ser descartada silenciosamente"]
    pub fn evaluate_ring_fault(&self) -> SafetyEStopState {
        if self.upper_dof != ETHERCAT_UPPER_DOF_COUNT || self.lower_dof != ETHERCAT_LOWER_DOF_COUNT
        {
            return SafetyEStopState::DeEnergized;
        }
        if self.cycle_time_us > ETHERCAT_MAX_CYCLE_TIME_US {
            return SafetyEStopState::DeEnergized;
        }
        match self.topology_state {
            EtherCatRingTopologyState::ClosedRing
            | EtherCatRingTopologyState::SingleCutDegraded => SafetyEStopState::Nominal,
            EtherCatRingTopologyState::DoubleCutFault => SafetyEStopState::DeEnergized,
        }
    }

    /// Retorna o código de alerta determinístico quando o anel está degradado ou fora do envelope.
    #[must_use = "código de alerta do anel EtherCAT não deve ser descartado silenciosamente"]
    pub fn degraded_alert_code(&self) -> Option<&'static str> {
        if self.topology_state == EtherCatRingTopologyState::DoubleCutFault {
            return Some("ETHERCAT_DOUBLE_CUT_FAULT");
        }
        if self.upper_dof != ETHERCAT_UPPER_DOF_COUNT || self.lower_dof != ETHERCAT_LOWER_DOF_COUNT
        {
            return Some("ETHERCAT_DOF_MISMATCH");
        }
        if self.cycle_time_us > ETHERCAT_MAX_CYCLE_TIME_US {
            return Some("ETHERCAT_CYCLE_LATENCY_OVERRUN");
        }
        match self.topology_state {
            EtherCatRingTopologyState::ClosedRing => None,
            EtherCatRingTopologyState::SingleCutDegraded => Some("ETHERCAT_SINGLE_CUT_DEGRADED"),
            EtherCatRingTopologyState::DoubleCutFault => Some("ETHERCAT_DOUBLE_CUT_FAULT"),
        }
    }
}

/// Decisão serializável de verificação de capacidade (`check_capability`).
#[must_use = "decisões de capacidade não devem ser descartadas silenciosamente"]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case", deny_unknown_fields)]
pub enum CapabilityCheckDecision {
    Allow { action: String },
    Deny { reason: String },
}

/// Carga útil de comando de atuador submetida para clamping determinístico pré-token (`CG-2`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActuatorCommandPayload {
    pub joint_id: String,
    pub torque_nm: f64,
    pub velocity_rad_s: f64,
    pub position_rad: f64,
    pub payload_nonce: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token_hex: Option<String>,
}

/// Atualização assinada de TTL de heartbeat proveniente do `arkhe-heartbeat-bridge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedHeartbeatUpdate {
    pub juno_height: u64,
    pub juno_timestamp: u64,
    pub proof_hash_hex: String,
    pub ttl_ms: u64,
    pub relayer_id: String,
    pub signature_hex: String,
    pub verifying_key_hex: String,
}

impl SignedHeartbeatUpdate {
    /// Calcula o digest BLAKE3 canônico sobre todos os campos semânticos do heartbeat on-chain.
    #[must_use]
    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SIGNED_HEARTBEAT_UPDATE_DOMAIN);
        hasher.update(&self.juno_height.to_le_bytes());
        hasher.update(&self.juno_timestamp.to_le_bytes());
        hasher.update(self.proof_hash_hex.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(&self.ttl_ms.to_le_bytes());
        hasher.update(self.relayer_id.as_bytes());
        hasher.update(&[0u8]);
        *hasher.finalize().as_bytes()
    }

    /// Constrói e assina uma atualização de heartbeat on-chain com a chave Ed25519 do bridge.
    pub fn sign(
        signing_key: &SigningKey,
        juno_height: u64,
        juno_timestamp: u64,
        proof_hash_hex: impl Into<String>,
        ttl_ms: u64,
        relayer_id: impl Into<String>,
    ) -> Result<Self, ProtocolError> {
        let proof_hash_hex = proof_hash_hex.into();
        let relayer_id = relayer_id.into();
        if juno_height == 0
            || juno_timestamp == 0
            || ttl_ms == 0
            || proof_hash_hex.trim().is_empty()
        {
            return Err(ProtocolError::InvalidHeartbeatUpdate(
                "juno_height, juno_timestamp, ttl_ms e proof_hash_hex devem ser não nulos".into(),
            ));
        }
        let mut update = Self {
            juno_height,
            juno_timestamp,
            proof_hash_hex,
            ttl_ms,
            relayer_id,
            signature_hex: String::new(),
            verifying_key_hex: hex::encode(signing_key.verifying_key().as_bytes()),
        };
        let digest = update.canonical_digest();
        let sig = signing_key.sign(&digest);
        update.signature_hex = hex::encode(sig.to_bytes());
        Ok(update)
    }

    /// Verifica a integridade semântica e a assinatura Ed25519 contra `expected_vk`.
    pub fn verify(&self, expected_vk: &VerifyingKey) -> Result<(), ProtocolError> {
        if self.juno_height == 0
            || self.juno_timestamp == 0
            || self.ttl_ms == 0
            || self.proof_hash_hex.trim().is_empty()
        {
            return Err(ProtocolError::InvalidHeartbeatUpdate(
                "campos obrigatórios ausentes ou zerados".into(),
            ));
        }
        let expected_vk_hex = hex::encode(expected_vk.as_bytes());
        if self.verifying_key_hex != expected_vk_hex {
            return Err(ProtocolError::VerifyingKeyMismatch);
        }
        let sig_bytes = hex::decode(self.signature_hex.trim())
            .map_err(|_| ProtocolError::InvalidSignature("hex inválido".into()))?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| ProtocolError::InvalidSignature("tamanho inválido".into()))?;
        let signature = Signature::from_bytes(&sig_arr);
        let digest = self.canonical_digest();
        expected_vk
            .verify(&digest, &signature)
            .map_err(|e| ProtocolError::InvalidSignature(e.to_string()))
    }
}

/// Comandos unificados do protocolo canônico `arkhe-safety-protocol`.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum CanonicalSafetyCommand {
    Status,
    Health,
    Heartbeat {
        seq: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        onchain_update: Option<SignedHeartbeatUpdate>,
    },
    PreDispatch {
        intent_digest: String,
        action: String,
        principal: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        policy_digest: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        semantic_payload: Option<serde_json::Value>,
    },
    PostExecution {
        intent_digest: String,
        authorization_ref: String,
        outcome: String,
    },
    ActuatorCommand {
        payload: ActuatorCommandPayload,
    },
    CheckCapability {
        principal: String,
        action: String,
        scope: String,
        now: u64,
    },
    #[serde(alias = "trigger_estop")]
    TriggerEStop {
        reason: String,
    },
    OperatorReset {
        reason: String,
    },
    DisableSafety {
        reason: String,
    },
    ModifyLimits {
        #[serde(default)]
        joint_id: Option<String>,
        max_torque_nm: f64,
    },
}

/// Representação wire estrita de [`CanonicalSafetyCommand`] com `deny_unknown_fields`.
///
/// Usa variantes struct vazias para `Status {}` e `Health {}` para contornar a
/// limitação do `serde` em variantes unitárias de enums com tag interna
/// (`#[serde(tag = "command")]`), preservando a API pública de [`CanonicalSafetyCommand`].
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
enum CanonicalSafetyCommandWire {
    Status {},
    Health {},
    Heartbeat {
        seq: u64,
        #[serde(default)]
        onchain_update: Option<SignedHeartbeatUpdate>,
    },
    PreDispatch {
        intent_digest: String,
        action: String,
        principal: String,
        #[serde(default)]
        policy_digest: Option<String>,
        #[serde(default)]
        semantic_payload: Option<serde_json::Value>,
    },
    PostExecution {
        intent_digest: String,
        authorization_ref: String,
        outcome: String,
    },
    ActuatorCommand {
        payload: ActuatorCommandPayload,
    },
    CheckCapability {
        principal: String,
        action: String,
        scope: String,
        now: u64,
    },
    #[serde(alias = "trigger_estop")]
    TriggerEStop {
        reason: String,
    },
    OperatorReset {
        reason: String,
    },
    DisableSafety {
        reason: String,
    },
    ModifyLimits {
        #[serde(default)]
        joint_id: Option<String>,
        max_torque_nm: f64,
    },
}

impl From<CanonicalSafetyCommandWire> for CanonicalSafetyCommand {
    fn from(wire: CanonicalSafetyCommandWire) -> Self {
        match wire {
            CanonicalSafetyCommandWire::Status {} => Self::Status,
            CanonicalSafetyCommandWire::Health {} => Self::Health,
            CanonicalSafetyCommandWire::Heartbeat {
                seq,
                onchain_update,
            } => Self::Heartbeat {
                seq,
                onchain_update,
            },
            CanonicalSafetyCommandWire::PreDispatch {
                intent_digest,
                action,
                principal,
                policy_digest,
                semantic_payload,
            } => Self::PreDispatch {
                intent_digest,
                action,
                principal,
                policy_digest,
                semantic_payload,
            },
            CanonicalSafetyCommandWire::PostExecution {
                intent_digest,
                authorization_ref,
                outcome,
            } => Self::PostExecution {
                intent_digest,
                authorization_ref,
                outcome,
            },
            CanonicalSafetyCommandWire::ActuatorCommand { payload } => {
                Self::ActuatorCommand { payload }
            }
            CanonicalSafetyCommandWire::CheckCapability {
                principal,
                action,
                scope,
                now,
            } => Self::CheckCapability {
                principal,
                action,
                scope,
                now,
            },
            CanonicalSafetyCommandWire::TriggerEStop { reason } => Self::TriggerEStop { reason },
            CanonicalSafetyCommandWire::OperatorReset { reason } => Self::OperatorReset { reason },
            CanonicalSafetyCommandWire::DisableSafety { reason } => Self::DisableSafety { reason },
            CanonicalSafetyCommandWire::ModifyLimits {
                joint_id,
                max_torque_nm,
            } => Self::ModifyLimits {
                joint_id,
                max_torque_nm,
            },
        }
    }
}

impl<'de> Deserialize<'de> for CanonicalSafetyCommand {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        CanonicalSafetyCommandWire::deserialize(deserializer).map(Into::into)
    }
}

/// Parâmetros nomeados para emissão e selagem criptográfica de um [`CanonicalSafetyReceipt`].
#[derive(Debug, Clone, PartialEq)]
pub struct SafetyReceiptInput {
    pub seq: u64,
    pub prev_hash_hex: String,
    pub phase: String,
    pub monotonic_ns: u64,
    pub subject: String,
    pub payload_nonce: u64,
    pub applied_torque_nm: f64,
    pub released_to_wbc: bool,
    pub allowed: bool,
    pub safety_state: SafetyEStopState,
    pub watchdog_stage: String,
    pub hardware_estop_active: bool,
}

/// Recibo canônico assinado em Ed25519 e encadeado em BLAKE3 emitido por `arkhe-safety-daemon`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalSafetyReceipt {
    #[serde(default)]
    pub seq: u64,
    #[serde(default = "default_genesis_hash")]
    pub prev_hash_hex: String,
    pub phase: String,
    pub monotonic_ns: u64,
    #[serde(alias = "joint_id")]
    pub subject: String,
    #[serde(default)]
    pub payload_nonce: u64,
    #[serde(default)]
    pub applied_torque_nm: f64,
    #[serde(default)]
    pub released_to_wbc: bool,
    #[serde(default)]
    pub allowed: bool,
    pub safety_state: SafetyEStopState,
    pub watchdog_stage: String,
    #[serde(default)]
    pub hardware_estop_active: bool,
    pub receipt_digest_hex: String,
    pub signature_hex: String,
    pub verifying_key_hex: String,
}

fn default_genesis_hash() -> String {
    GENESIS_RECEIPT_HASH_HEX.to_string()
}

fn default_true() -> bool {
    true
}

impl CanonicalSafetyReceipt {
    /// Calcula o digest BLAKE3 canônico encadeado (`prev_hash_hex` + campos semânticos).
    #[must_use]
    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(CANONICAL_SAFETY_RECEIPT_DOMAIN);
        hasher.update(&self.seq.to_le_bytes());
        hasher.update(self.prev_hash_hex.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(self.phase.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(&self.monotonic_ns.to_le_bytes());
        hasher.update(self.subject.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(&self.payload_nonce.to_le_bytes());
        hasher.update(&self.applied_torque_nm.to_bits().to_le_bytes());
        hasher.update(&[u8::from(self.released_to_wbc)]);
        hasher.update(&[u8::from(self.allowed)]);
        let state_tag = match self.safety_state {
            SafetyEStopState::Nominal => 0u8,
            SafetyEStopState::ActiveStop => 1u8,
            SafetyEStopState::StablePosture => 2u8,
            SafetyEStopState::DeEnergized => 3u8,
        };
        hasher.update(&[state_tag]);
        hasher.update(self.watchdog_stage.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(&[u8::from(self.hardware_estop_active)]);
        *hasher.finalize().as_bytes()
    }

    /// Constrói e assina um recibo canônico encadeado a partir de [`SafetyReceiptInput`].
    pub fn seal_input(signing_key: &SigningKey, input: SafetyReceiptInput) -> Self {
        let mut receipt = Self {
            seq: input.seq,
            prev_hash_hex: input.prev_hash_hex,
            phase: input.phase,
            monotonic_ns: input.monotonic_ns,
            subject: input.subject,
            payload_nonce: input.payload_nonce,
            applied_torque_nm: input.applied_torque_nm,
            released_to_wbc: input.released_to_wbc,
            allowed: input.allowed,
            safety_state: input.safety_state,
            watchdog_stage: input.watchdog_stage,
            hardware_estop_active: input.hardware_estop_active,
            receipt_digest_hex: String::new(),
            signature_hex: String::new(),
            verifying_key_hex: hex::encode(signing_key.verifying_key().as_bytes()),
        };
        let digest = receipt.canonical_digest();
        let sig = signing_key.sign(&digest);
        receipt.receipt_digest_hex = hex::encode(digest);
        receipt.signature_hex = hex::encode(sig.to_bytes());
        receipt
    }

    /// Constrói e assina um recibo canônico encadeado ao hash `prev_hash_hex`.
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        signing_key: &SigningKey,
        seq: u64,
        prev_hash_hex: impl Into<String>,
        phase: impl Into<String>,
        monotonic_ns: u64,
        subject: impl Into<String>,
        payload_nonce: u64,
        applied_torque_nm: f64,
        released_to_wbc: bool,
        allowed: bool,
        safety_state: SafetyEStopState,
        watchdog_stage: impl Into<String>,
        hardware_estop_active: bool,
    ) -> Self {
        Self::seal_input(
            signing_key,
            SafetyReceiptInput {
                seq,
                prev_hash_hex: prev_hash_hex.into(),
                phase: phase.into(),
                monotonic_ns,
                subject: subject.into(),
                payload_nonce,
                applied_torque_nm,
                released_to_wbc,
                allowed,
                safety_state,
                watchdog_stage: watchdog_stage.into(),
                hardware_estop_active,
            },
        )
    }

    /// Verifica o digest BLAKE3 e a assinatura Ed25519 contra `expected_vk`.
    pub fn verify(&self, expected_vk: &VerifyingKey) -> Result<(), ProtocolError> {
        let expected_digest = self.canonical_digest();
        let expected_digest_hex = hex::encode(expected_digest);
        if self.receipt_digest_hex != expected_digest_hex {
            return Err(ProtocolError::DigestMismatch);
        }
        let expected_vk_hex = hex::encode(expected_vk.as_bytes());
        if self.verifying_key_hex != expected_vk_hex {
            return Err(ProtocolError::VerifyingKeyMismatch);
        }
        let sig_bytes = hex::decode(self.signature_hex.trim())
            .map_err(|_| ProtocolError::InvalidSignature("hex inválido".into()))?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| ProtocolError::InvalidSignature("tamanho inválido".into()))?;
        let signature = Signature::from_bytes(&sig_arr);
        expected_vk
            .verify(&expected_digest, &signature)
            .map_err(|e| ProtocolError::InvalidSignature(e.to_string()))
    }

    /// Verifica uma sequência encadeada de recibos BLAKE3 + Ed25519.
    pub fn verify_chain(
        receipts: &[Self],
        expected_vk: &VerifyingKey,
    ) -> Result<(), ProtocolError> {
        let mut expected_prev = GENESIS_RECEIPT_HASH_HEX.to_string();
        let mut expected_seq = 1u64;
        for (index, receipt) in receipts.iter().enumerate() {
            if receipt.seq != expected_seq {
                return Err(ProtocolError::SequenceMismatch {
                    index,
                    expected: expected_seq,
                    actual: receipt.seq,
                });
            }
            if receipt.prev_hash_hex != expected_prev {
                return Err(ProtocolError::BrokenReceiptChain {
                    index,
                    expected: expected_prev,
                    actual: receipt.prev_hash_hex.clone(),
                });
            }
            receipt.verify(expected_vk)?;
            expected_prev = receipt.receipt_digest_hex.clone();
            expected_seq = expected_seq.saturating_add(1);
        }
        Ok(())
    }
}

/// Resumo de avaliação de comando de atuador na resposta canônica.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalCommandEvaluation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clamped: Option<serde_json::Value>,
    pub pre_token_clamp_applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_verdict: Option<String>,
    pub released_to_wbc: bool,
    pub applied_torque_nm: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safety_state: Option<SafetyEStopState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_closed_triggered: Option<bool>,
}

/// Envelope de resposta canônico retornado por `arkhe-safety-daemon`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalSafetyResponse {
    pub ok: bool,
    #[serde(default)]
    pub allowed: bool,
    pub code: String,
    pub safety_state: SafetyEStopState,
    pub watchdog_level: SafetyWatchdogLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watchdog_stage: Option<String>,
    #[serde(default)]
    pub hardware_estop_active: bool,
    #[serde(default)]
    pub sto_latched: bool,
    #[serde(default)]
    pub quick_stop_latched: bool,
    #[serde(default = "default_true")]
    pub audit_healthy: bool,
    #[serde(default)]
    pub clamps_active: bool,
    #[serde(default = "default_true")]
    pub onchain_heartbeat_fresh: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onchain_heartbeat_ttl_remaining_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_cpu: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_uid: Option<u32>,
    #[serde(default)]
    pub audit_events: usize,
    #[serde(default = "default_true")]
    pub external_heartbeat_fresh: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_heartbeat_ttl_remaining_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_evaluation: Option<CanonicalCommandEvaluation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_stop_telemetry: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_decision: Option<CapabilityCheckDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<CanonicalSafetyReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ethercat_ring: Option<EtherCatRingDiagnostics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl CanonicalSafetyResponse {
    /// Retorna `true` somente quando o plano de segurança está nominal, com watchdog
    /// saudável, sem E-stop/STO ativo, auditoria íntegra, heartbeat on-chain/externo válido
    /// e anel EtherCAT (quando reportado) dentro do envelope fail-closed.
    ///
    /// # Exemplo (`compile_fail`)
    ///
    /// Ignorar o retorno booleano de [`CanonicalSafetyResponse::is_nominal_for_actuation`]
    /// é erro de compilação sob `#![deny(unused_must_use)]`:
    ///
    /// ```compile_fail
    /// #![deny(unused_must_use)]
    /// use arkhe_safety_protocol::{CanonicalSafetyResponse, SafetyEStopState, SafetyWatchdogLevel};
    ///
    /// let response = CanonicalSafetyResponse {
    ///     ok: true,
    ///     allowed: true,
    ///     code: "OK".into(),
    ///     safety_state: SafetyEStopState::Nominal,
    ///     watchdog_level: SafetyWatchdogLevel::Healthy,
    ///     watchdog_stage: Some("NOMINAL".into()),
    ///     hardware_estop_active: false,
    ///     sto_latched: false,
    ///     quick_stop_latched: false,
    ///     audit_healthy: true,
    ///     clamps_active: false,
    ///     onchain_heartbeat_fresh: true,
    ///     onchain_heartbeat_ttl_remaining_ms: None,
    ///     pinned_cpu: None,
    ///     peer_uid: None,
    ///     audit_events: 0,
    ///     external_heartbeat_fresh: true,
    ///     external_heartbeat_ttl_remaining_secs: None,
    ///     command_evaluation: None,
    ///     active_stop_telemetry: None,
    ///     capability_decision: None,
    ///     receipt: None,
    ///     ethercat_ring: None,
    ///     error: None,
    /// };
    /// response.is_nominal_for_actuation();
    /// ```
    #[must_use = "verificação nominal de atuação não deve ser descartada silenciosamente"]
    pub fn is_nominal_for_actuation(&self) -> bool {
        let stage_nominal = match self.watchdog_stage.as_deref() {
            Some(stage) => stage == "NOMINAL",
            None => true,
        };
        let ring_nominal = match self.ethercat_ring.as_ref() {
            Some(ring) => ring.evaluate_ring_fault() == SafetyEStopState::Nominal,
            None => true,
        };
        self.ok
            && self.safety_state == SafetyEStopState::Nominal
            && self.watchdog_level == SafetyWatchdogLevel::Healthy
            && stage_nominal
            && ring_nominal
            && !self.hardware_estop_active
            && !self.sto_latched
            && self.audit_healthy
            && self.onchain_heartbeat_fresh
            && self.external_heartbeat_fresh
    }
}

/// Serializa uma mensagem do protocolo canônico como linha JSON terminada por `\n`.
pub fn encode_json_line<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtocolError> {
    let mut bytes = serde_json::to_vec(value).map_err(|e| ProtocolError::Json(e.to_string()))?;
    if bytes.is_empty() {
        return Err(ProtocolError::EmptyFrame);
    }
    if bytes.len() > MAX_CANONICAL_LINE_BYTES {
        return Err(ProtocolError::FrameTooLarge {
            actual: bytes.len(),
            max: MAX_CANONICAL_LINE_BYTES,
        });
    }
    bytes.push(b'\n');
    Ok(bytes)
}

struct DuplicateKeyGuard<'a>(&'a mut Option<String>);

impl<'de> DeserializeSeed<'de> for DuplicateKeyGuard<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for DuplicateKeyGuard<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("qualquer valor JSON válido sem chaves duplicadas")
    }

    fn visit_bool<E>(self, _v: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _v: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _v: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, _v: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_bytes<E>(self, _v: &[u8]) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while seq.next_element_seed(DuplicateKeyGuard(self.0))?.is_some() {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if seen.contains(&key) {
                *self.0 = Some(key);
                return Err(de::Error::custom("chave JSON duplicada"));
            }
            seen.insert(key);
            map.next_value_seed(DuplicateKeyGuard(self.0))?;
        }
        Ok(())
    }
}

fn reject_duplicate_json_keys(trimmed: &str) -> Result<(), ProtocolError> {
    let mut duplicate_key = None;
    let mut deserializer = serde_json::Deserializer::from_str(trimmed);
    let scan = DuplicateKeyGuard(&mut duplicate_key).deserialize(&mut deserializer);
    if let Some(key) = duplicate_key {
        return Err(ProtocolError::DuplicateJsonKey(key));
    }
    scan.map_err(|e| ProtocolError::Json(e.to_string()))?;
    deserializer
        .end()
        .map_err(|e| ProtocolError::Json(e.to_string()))
}

/// Desserializa uma linha JSON canônica aplicando limites de tamanho e rejeição
/// fail-closed de chaves JSON duplicadas em qualquer nível de aninhamento.
pub fn decode_json_line<T: DeserializeOwned>(line: &str) -> Result<T, ProtocolError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(ProtocolError::EmptyFrame);
    }
    if trimmed.len() > MAX_CANONICAL_LINE_BYTES {
        return Err(ProtocolError::FrameTooLarge {
            actual: trimmed.len(),
            max: MAX_CANONICAL_LINE_BYTES,
        });
    }
    reject_duplicate_json_keys(trimmed)?;
    serde_json::from_str(trimmed).map_err(|e| ProtocolError::Json(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_command_roundtrip_and_trigger_estop_alias() {
        let cmd = CanonicalSafetyCommand::TriggerEStop {
            reason: "operator_emergency".into(),
        };
        let encoded = encode_json_line(&cmd).unwrap();
        let text = std::str::from_utf8(&encoded).unwrap();
        assert!(text.contains("\"command\":\"trigger_e_stop\""));
        let decoded: CanonicalSafetyCommand = decode_json_line(text).unwrap();
        assert!(matches!(
            decoded,
            CanonicalSafetyCommand::TriggerEStop { ref reason } if reason == "operator_emergency"
        ));

        // Legacy alias `trigger_estop` still parses into `TriggerEStop`.
        let legacy: CanonicalSafetyCommand =
            decode_json_line(r#"{"command":"trigger_estop","reason":"legacy"}"#).unwrap();
        assert!(matches!(
            legacy,
            CanonicalSafetyCommand::TriggerEStop { ref reason } if reason == "legacy"
        ));
    }

    #[test]
    fn canonical_receipt_blake3_chain_and_ed25519_verification() {
        let sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let vk = sk.verifying_key();

        let r1 = CanonicalSafetyReceipt::seal(
            &sk,
            1,
            GENESIS_RECEIPT_HASH_HEX,
            "pre_dispatch",
            1000,
            "intent-1",
            1,
            0.0,
            false,
            true,
            SafetyEStopState::Nominal,
            "NOMINAL",
            false,
        );
        let r2 = CanonicalSafetyReceipt::seal(
            &sk,
            2,
            &r1.receipt_digest_hex,
            "post_execution",
            2000,
            "intent-1",
            2,
            0.0,
            false,
            true,
            SafetyEStopState::Nominal,
            "NOMINAL",
            false,
        );

        CanonicalSafetyReceipt::verify_chain(&[r1.clone(), r2.clone()], &vk)
            .expect("valid receipt chain must verify");

        // Tampering with any field must fail closed.
        let mut tampered = r2.clone();
        tampered.allowed = false;
        assert_eq!(tampered.verify(&vk), Err(ProtocolError::DigestMismatch));

        // Breaking the chain link must fail closed.
        let mut broken = r2;
        broken.prev_hash_hex = GENESIS_RECEIPT_HASH_HEX.to_string();
        assert!(matches!(
            CanonicalSafetyReceipt::verify_chain(&[r1, broken], &vk),
            Err(ProtocolError::BrokenReceiptChain { index: 1, .. })
        ));
    }

    #[test]
    fn safety_receipt_input_seal_matches_canonical_chain_and_wire_format() {
        let sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let vk = sk.verifying_key();

        let r1 = CanonicalSafetyReceipt::seal_input(
            &sk,
            SafetyReceiptInput {
                seq: 1,
                prev_hash_hex: GENESIS_RECEIPT_HASH_HEX.to_string(),
                phase: "pre_dispatch".to_string(),
                monotonic_ns: 1_500,
                subject: "hip_left".to_string(),
                payload_nonce: 42,
                applied_torque_nm: 12.5,
                released_to_wbc: true,
                allowed: true,
                safety_state: SafetyEStopState::Nominal,
                watchdog_stage: "NOMINAL".to_string(),
                hardware_estop_active: false,
            },
        );
        let r2 = CanonicalSafetyReceipt::seal_input(
            &sk,
            SafetyReceiptInput {
                seq: 2,
                prev_hash_hex: r1.receipt_digest_hex.clone(),
                phase: "post_execution".to_string(),
                monotonic_ns: 2_500,
                subject: "hip_left".to_string(),
                payload_nonce: 43,
                applied_torque_nm: 0.0,
                released_to_wbc: false,
                allowed: true,
                safety_state: SafetyEStopState::Nominal,
                watchdog_stage: "NOMINAL".to_string(),
                hardware_estop_active: false,
            },
        );

        CanonicalSafetyReceipt::verify_chain(&[r1.clone(), r2], &vk)
            .expect("cadeia de recibos via SafetyReceiptInput deve verificar");
        let encoded = encode_json_line(&r1).expect("serializar recibo");
        let decoded: CanonicalSafetyReceipt =
            decode_json_line(std::str::from_utf8(&encoded).unwrap()).expect("desserializar recibo");
        assert_eq!(decoded, r1);
    }

    #[test]
    fn signed_heartbeat_update_verifies_and_rejects_tamper() {
        let sk = SigningKey::from_bytes(&[0x22u8; 32]);
        let vk = sk.verifying_key();

        let update = SignedHeartbeatUpdate::sign(
            &sk,
            12345,
            1_700_000_000,
            "ab".repeat(32),
            5_000,
            "arkhe-heartbeat-bridge",
        )
        .unwrap();
        update.verify(&vk).expect("valid heartbeat update");

        let mut tampered = update.clone();
        tampered.ttl_ms = 999_999;
        assert!(matches!(
            tampered.verify(&vk),
            Err(ProtocolError::InvalidSignature(_))
        ));
    }

    #[test]
    fn read_bounded_file_to_string_enforces_limit_and_utf8() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-protocol-bounded-file-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let exact_path = dir.join("exact.txt");
        std::fs::write(&exact_path, "abcdef").unwrap();
        assert_eq!(
            read_bounded_file_to_string(&exact_path, 6).unwrap(),
            "abcdef"
        );
        assert_eq!(
            read_bounded_file_to_string(&exact_path, 5),
            Err(BoundedIoError::LimitExceeded { max_bytes: 5 })
        );

        let invalid_utf8_path = dir.join("invalid.bin");
        std::fs::write(&invalid_utf8_path, [0xffu8, 0xfe, 0xfd]).unwrap();
        assert!(matches!(
            read_bounded_file_to_string(&invalid_utf8_path, 16),
            Err(BoundedIoError::InvalidUtf8(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_bounded_line_reuses_buffer_and_rejects_oversized_or_invalid_utf8() {
        use std::io::Cursor;

        let mut cursor = Cursor::new(b"linha-1\nlinha-2\r\nlinha-3".as_slice());
        let mut buf = Vec::new();
        assert_eq!(
            read_bounded_line(&mut cursor, &mut buf, 16).unwrap(),
            Some("linha-1")
        );
        assert_eq!(
            read_bounded_line(&mut cursor, &mut buf, 16).unwrap(),
            Some("linha-2")
        );
        assert_eq!(
            read_bounded_line(&mut cursor, &mut buf, 16).unwrap(),
            Some("linha-3")
        );
        assert_eq!(read_bounded_line(&mut cursor, &mut buf, 16).unwrap(), None);

        // Linha sem '\n' acima do limite falha fechado em O(min(M, MAX)).
        let oversized = vec![b'x'; 64];
        let mut oversized_cursor = Cursor::new(oversized.as_slice());
        assert_eq!(
            read_bounded_line(&mut oversized_cursor, &mut buf, 16),
            Err(BoundedIoError::LimitExceeded { max_bytes: 16 })
        );
        assert!(buf.is_empty());

        // UTF-8 inválido falha fechado.
        let mut bad_utf8 = Cursor::new([0xffu8, 0xfe, b'\n'].as_slice());
        assert!(matches!(
            read_bounded_line(&mut bad_utf8, &mut buf, 16),
            Err(BoundedIoError::InvalidUtf8(_))
        ));
    }
}
