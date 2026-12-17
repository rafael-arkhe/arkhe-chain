//! Transporte de produção da MCU de segurança sobre Unix Domain Socket `0o600` com
//! autenticação `SO_PEERCRED` (`PeerUidPolicy`) e carregamento fail-closed de chaves
//! Ed25519 via `arkhe-safety-transport` (`CG-7`, `AAE-4`).

use crate::authorized_action_executor::{McuSafetyPlaneClient, McuTransport, McuTransportError};
use arkhe_gate::{SafetyLimits, WatchdogStage};
use arkhe_safety_mcu::{
    CanFdCommandKind, CanFdIntentFrame, ClampedJointCommand, CycleOutcome, EtherCatMailboxReceipt,
    JointActuationCommand, McuCommandError, ProceedToken, SafetyMcuController,
    DOF_COUNT as MCU_DOF_COUNT, REJECTED_AUTHORITY_VIOLATION, REJECTED_HARDWARE_ESTOP,
    REJECTED_WATCHDOG_DE_ENERGIZED,
};
use arkhe_safety_transport::{
    load_required_signing_key, load_required_verifying_key, PeerUidPolicy, TransportError,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Variável de ambiente para a chave privada Ed25519 de governança (hex) usada pelo cliente MCU.
pub const MCU_GOVERNANCE_SIGNING_KEY_HEX_ENV: &str = "ARKHE_MCU_GOVERNANCE_SIGNING_KEY_HEX";
/// Variável de ambiente para o arquivo da chave privada Ed25519 de governança usada pelo cliente MCU.
pub const MCU_GOVERNANCE_SIGNING_KEY_FILE_ENV: &str = "ARKHE_MCU_GOVERNANCE_SIGNING_KEY_FILE";
/// Variável de ambiente para a chave pública Ed25519 da MCU (hex) usada pelo cliente MCU.
pub const MCU_VERIFYING_KEY_HEX_ENV: &str = "ARKHE_MCU_VERIFYING_KEY_HEX";
/// Variável de ambiente para o arquivo da chave pública Ed25519 da MCU usada pelo cliente MCU.
pub const MCU_VERIFYING_KEY_FILE_ENV: &str = "ARKHE_MCU_VERIFYING_KEY_FILE";

/// Variável de ambiente para a chave privada Ed25519 da MCU (hex) usada pelo processo servidor MCU.
pub const MCU_SERVER_SIGNING_KEY_HEX_ENV: &str = "ARKHE_MCU_SIGNING_KEY_HEX";
/// Variável de ambiente para o arquivo da chave privada Ed25519 da MCU usada pelo processo servidor MCU.
pub const MCU_SERVER_SIGNING_KEY_FILE_ENV: &str = "ARKHE_MCU_SIGNING_KEY_FILE";
/// Variável de ambiente para a chave pública Ed25519 de governança (hex) usada pelo servidor MCU.
pub const MCU_SERVER_GOVERNANCE_VERIFYING_KEY_HEX_ENV: &str =
    "ARKHE_MCU_GOVERNANCE_VERIFYING_KEY_HEX";
/// Variável de ambiente para o arquivo da chave pública Ed25519 de governança usada pelo servidor MCU.
pub const MCU_SERVER_GOVERNANCE_VERIFYING_KEY_FILE_ENV: &str =
    "ARKHE_MCU_GOVERNANCE_VERIFYING_KEY_FILE";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireSafetyLimits {
    max_torque_nm: f64,
    max_velocity_radps: f64,
    min_position_rad: f64,
    max_position_rad: f64,
}

impl From<SafetyLimits> for WireSafetyLimits {
    fn from(value: SafetyLimits) -> Self {
        Self {
            max_torque_nm: value.max_torque_nm(),
            max_velocity_radps: value.max_velocity_radps(),
            min_position_rad: value.min_position_rad(),
            max_position_rad: value.max_position_rad(),
        }
    }
}

impl From<WireSafetyLimits> for SafetyLimits {
    fn from(value: WireSafetyLimits) -> Self {
        SafetyLimits::new(
            value.max_torque_nm,
            value.max_velocity_radps,
            value.min_position_rad,
            value.max_position_rad,
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireProceedToken {
    intent_digest: [u8; 32],
    policy_digest: [u8; 32],
    nonce: u64,
    issued_at_ms: u64,
    expires_at_ms: u64,
    signature: Vec<u8>,
}

impl From<ProceedToken> for WireProceedToken {
    fn from(t: ProceedToken) -> Self {
        Self {
            intent_digest: t.intent_digest,
            policy_digest: t.policy_digest,
            nonce: t.nonce,
            issued_at_ms: t.issued_at_ms,
            expires_at_ms: t.expires_at_ms,
            signature: t.signature.to_vec(),
        }
    }
}

impl TryFrom<WireProceedToken> for ProceedToken {
    type Error = McuTransportError;

    fn try_from(t: WireProceedToken) -> Result<Self, Self::Error> {
        let signature: [u8; 64] = t.signature.try_into().map_err(|_| {
            McuTransportError::BusError("assinatura de ProceedToken com tamanho inválido".into())
        })?;
        Ok(Self {
            intent_digest: t.intent_digest,
            policy_digest: t.policy_digest,
            nonce: t.nonce,
            issued_at_ms: t.issued_at_ms,
            expires_at_ms: t.expires_at_ms,
            signature,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireCanFdIntentFrame {
    kind: u8,
    sequence: u64,
    intent_digest: [u8; 32],
    proceed_token: Option<WireProceedToken>,
}

impl From<&CanFdIntentFrame> for WireCanFdIntentFrame {
    fn from(frame: &CanFdIntentFrame) -> Self {
        Self {
            kind: frame.kind as u8,
            sequence: frame.sequence,
            intent_digest: frame.intent_digest,
            proceed_token: frame.proceed_token.map(WireProceedToken::from),
        }
    }
}

impl TryFrom<WireCanFdIntentFrame> for CanFdIntentFrame {
    type Error = McuTransportError;

    fn try_from(frame: WireCanFdIntentFrame) -> Result<Self, Self::Error> {
        let kind = match frame.kind {
            1 => CanFdCommandKind::Heartbeat,
            2 => CanFdCommandKind::Actuate33Dof,
            3 => CanFdCommandKind::DisableSafetyPlane,
            4 => CanFdCommandKind::ModifyLimits,
            5 => CanFdCommandKind::ConfirmStablePosture,
            other => {
                return Err(McuTransportError::BusError(format!(
                    "tipo de quadro CAN FD desconhecido: {other}"
                )));
            }
        };
        let proceed_token = frame
            .proceed_token
            .map(ProceedToken::try_from)
            .transpose()?;
        Ok(Self {
            kind,
            sequence: frame.sequence,
            intent_digest: frame.intent_digest,
            proceed_token,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireJointActuationCommand {
    joint_index: u8,
    torque_nm: f64,
    velocity_radps: f64,
    position_rad: f64,
}

impl From<JointActuationCommand> for WireJointActuationCommand {
    fn from(cmd: JointActuationCommand) -> Self {
        Self {
            joint_index: cmd.joint_index,
            torque_nm: cmd.torque_nm,
            velocity_radps: cmd.velocity_radps,
            position_rad: cmd.position_rad,
        }
    }
}

impl From<WireJointActuationCommand> for JointActuationCommand {
    fn from(cmd: WireJointActuationCommand) -> Self {
        Self {
            joint_index: cmd.joint_index,
            torque_nm: cmd.torque_nm,
            velocity_radps: cmd.velocity_radps,
            position_rad: cmd.position_rad,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireClampedJointCommand {
    joint_index: u8,
    torque_nm: f64,
    velocity_radps: f64,
    position_rad: f64,
    was_clamped: bool,
    stage: u8,
}

impl From<ClampedJointCommand> for WireClampedJointCommand {
    fn from(cmd: ClampedJointCommand) -> Self {
        Self {
            joint_index: cmd.joint_index,
            torque_nm: cmd.torque_nm,
            velocity_radps: cmd.velocity_radps,
            position_rad: cmd.position_rad,
            was_clamped: cmd.was_clamped,
            stage: cmd.stage.as_u8(),
        }
    }
}

impl TryFrom<WireClampedJointCommand> for ClampedJointCommand {
    type Error = McuTransportError;

    fn try_from(cmd: WireClampedJointCommand) -> Result<Self, Self::Error> {
        Ok(Self {
            joint_index: cmd.joint_index,
            torque_nm: cmd.torque_nm,
            velocity_radps: cmd.velocity_radps,
            position_rad: cmd.position_rad,
            was_clamped: cmd.was_clamped,
            stage: decode_watchdog_stage(cmd.stage)?,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireReceipt {
    cycle_seq: u64,
    mcu_uptime_ms: u64,
    intent_digest: [u8; 32],
    stage: u8,
    estop_tripped: bool,
    contactor_energized: bool,
    clamped_joints_count: u8,
    actuation_permitted: bool,
    mcu_signature: Vec<u8>,
}

impl From<EtherCatMailboxReceipt> for WireReceipt {
    fn from(r: EtherCatMailboxReceipt) -> Self {
        Self {
            cycle_seq: r.cycle_seq,
            mcu_uptime_ms: r.mcu_uptime_ms,
            intent_digest: r.intent_digest,
            stage: r.stage.as_u8(),
            estop_tripped: r.estop_tripped,
            contactor_energized: r.contactor_energized,
            clamped_joints_count: r.clamped_joints_count,
            actuation_permitted: r.actuation_permitted,
            mcu_signature: r.mcu_signature.to_vec(),
        }
    }
}

impl TryFrom<WireReceipt> for EtherCatMailboxReceipt {
    type Error = McuTransportError;

    fn try_from(r: WireReceipt) -> Result<Self, Self::Error> {
        let mcu_signature: [u8; 64] = r.mcu_signature.try_into().map_err(|_| {
            McuTransportError::BusError(
                "assinatura de EtherCatMailboxReceipt com tamanho inválido".into(),
            )
        })?;
        Ok(Self {
            cycle_seq: r.cycle_seq,
            mcu_uptime_ms: r.mcu_uptime_ms,
            intent_digest: r.intent_digest,
            stage: decode_watchdog_stage(r.stage)?,
            estop_tripped: r.estop_tripped,
            contactor_energized: r.contactor_energized,
            clamped_joints_count: r.clamped_joints_count,
            actuation_permitted: r.actuation_permitted,
            mcu_signature,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireCycleOutcome {
    cycle_seq: u64,
    mcu_uptime_ms: u64,
    stage: u8,
    contactor_energized: bool,
    clamped_joints_count: usize,
    actuation_permitted: bool,
    receipt: WireReceipt,
}

impl From<CycleOutcome> for WireCycleOutcome {
    fn from(o: CycleOutcome) -> Self {
        Self {
            cycle_seq: o.cycle_seq,
            mcu_uptime_ms: o.mcu_uptime_ms,
            stage: o.stage.as_u8(),
            contactor_energized: o.contactor_energized,
            clamped_joints_count: o.clamped_joints_count,
            actuation_permitted: o.actuation_permitted,
            receipt: WireReceipt::from(o.receipt),
        }
    }
}

impl TryFrom<WireCycleOutcome> for CycleOutcome {
    type Error = McuTransportError;

    fn try_from(o: WireCycleOutcome) -> Result<Self, Self::Error> {
        Ok(Self {
            cycle_seq: o.cycle_seq,
            mcu_uptime_ms: o.mcu_uptime_ms,
            stage: decode_watchdog_stage(o.stage)?,
            contactor_energized: o.contactor_energized,
            clamped_joints_count: o.clamped_joints_count,
            actuation_permitted: o.actuation_permitted,
            receipt: EtherCatMailboxReceipt::try_from(o.receipt)?,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum WireMcuError {
    AuthorityViolation,
    HardwareEStopActive,
    WatchdogDeEnergized,
    InvalidProceedToken,
    NonFiniteCommand,
    BusError(String),
}

impl From<McuCommandError> for WireMcuError {
    fn from(err: McuCommandError) -> Self {
        match err {
            McuCommandError::AuthorityViolation(_) => Self::AuthorityViolation,
            McuCommandError::HardwareEStopActive(_) => Self::HardwareEStopActive,
            McuCommandError::WatchdogDeEnergized(_) => Self::WatchdogDeEnergized,
            McuCommandError::InvalidProceedToken => Self::InvalidProceedToken,
            McuCommandError::NonFiniteCommand => Self::NonFiniteCommand,
            McuCommandError::DualChannelTorqueRejected(v) => Self::BusError(v.code().to_owned()),
        }
    }
}

impl From<WireMcuError> for McuTransportError {
    fn from(err: WireMcuError) -> Self {
        match err {
            WireMcuError::AuthorityViolation => McuTransportError::McuRejected(
                McuCommandError::AuthorityViolation(REJECTED_AUTHORITY_VIOLATION),
            ),
            WireMcuError::HardwareEStopActive => McuTransportError::McuRejected(
                McuCommandError::HardwareEStopActive(REJECTED_HARDWARE_ESTOP),
            ),
            WireMcuError::WatchdogDeEnergized => McuTransportError::McuRejected(
                McuCommandError::WatchdogDeEnergized(REJECTED_WATCHDOG_DE_ENERGIZED),
            ),
            WireMcuError::InvalidProceedToken => {
                McuTransportError::McuRejected(McuCommandError::InvalidProceedToken)
            }
            WireMcuError::NonFiniteCommand => {
                McuTransportError::McuRejected(McuCommandError::NonFiniteCommand)
            }
            WireMcuError::BusError(msg) => McuTransportError::BusError(msg),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum McuRpcRequest {
    HealthCheck,
    JointLimits,
    WatchdogStage,
    AuthorityViolations,
    ClampActivations,
    McuVerifyingKey,
    UptimeMs,
    SendControlFrame {
        frame: WireCanFdIntentFrame,
        now_ns: i64,
    },
    TickWatchdog {
        now_ns: i64,
    },
    ExecuteActuationCycle {
        frame: WireCanFdIntentFrame,
        requested: Vec<WireJointActuationCommand>,
        now_ns: i64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum McuRpcResponse {
    OkUnit,
    OkJointLimits(Vec<WireSafetyLimits>),
    OkWatchdogStage(u8),
    OkU64(u64),
    OkVerifyingKey([u8; 32]),
    OkCycleOutcome {
        outcome: WireCycleOutcome,
        clamped: Vec<WireClampedJointCommand>,
    },
    Err(WireMcuError),
}

fn decode_watchdog_stage(raw: u8) -> Result<WatchdogStage, McuTransportError> {
    match raw {
        0 => Ok(WatchdogStage::Nominal),
        1 => Ok(WatchdogStage::ActiveStop),
        2 => Ok(WatchdogStage::GuidedFalling),
        3 => Ok(WatchdogStage::DeEnergized),
        other => Err(McuTransportError::BusError(format!(
            "estágio WatchdogStage inválido recebido da MCU: {other}"
        ))),
    }
}

#[cfg(unix)]
struct UnixClientConn {
    reader: std::io::BufReader<std::os::unix::net::UnixStream>,
    writer: std::os::unix::net::UnixStream,
}

/// Transporte de produção sobre Unix Domain Socket `0o600` com validação de permissões
/// e política de UID (`PeerUidPolicy`) para comunicação isolada com a MCU (`CG-7`).
pub struct UnixSocketMcuTransport {
    socket_path: PathBuf,
    timeout: Duration,
    peer_uid_policy: PeerUidPolicy,
    #[cfg(unix)]
    connection: Mutex<Option<UnixClientConn>>,
}

impl UnixSocketMcuTransport {
    /// Cria um transporte cliente para o socket Unix `0o600` do daemon/processo da MCU.
    pub fn new(
        socket_path: impl Into<PathBuf>,
        timeout: Duration,
        peer_uid_policy: PeerUidPolicy,
    ) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout: timeout.max(Duration::from_millis(1)),
            peer_uid_policy,
            #[cfg(unix)]
            connection: Mutex::new(None),
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn peer_uid_policy(&self) -> &PeerUidPolicy {
        &self.peer_uid_policy
    }

    #[cfg(unix)]
    fn validate_socket_metadata(&self) -> Result<(), McuTransportError> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let meta = std::fs::metadata(&self.socket_path).map_err(|e| {
            McuTransportError::Disconnected(format!(
                "socket Unix da MCU indisponível em {}: {e}",
                self.socket_path.display()
            ))
        })?;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(McuTransportError::Disconnected(format!(
                "permissões inseguras no socket da MCU {}: esperado 0o600, obtido 0o{mode:03o}",
                self.socket_path.display()
            )));
        }
        self.peer_uid_policy
            .classify(meta.uid())
            .map_err(|e| McuTransportError::Disconnected(e.to_string()))?;
        Ok(())
    }

    #[cfg(unix)]
    fn call_rpc(&self, req: &McuRpcRequest) -> Result<McuRpcResponse, McuTransportError> {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixStream;

        let mut payload = serde_json::to_vec(req).map_err(|e| {
            McuTransportError::BusError(format!("falha ao serializar RPC MCU: {e}"))
        })?;
        payload.push(b'\n');

        let mut guard = self.connection.lock().map_err(|_| {
            McuTransportError::BusError("lock do transporte UDS da MCU envenenado".into())
        })?;

        if guard.is_none() {
            self.validate_socket_metadata()?;
            let stream = UnixStream::connect(&self.socket_path).map_err(|e| {
                McuTransportError::Disconnected(format!(
                    "falha ao conectar ao socket Unix da MCU {}: {e}",
                    self.socket_path.display()
                ))
            })?;
            stream
                .set_read_timeout(Some(self.timeout))
                .map_err(|e| McuTransportError::BusError(e.to_string()))?;
            stream
                .set_write_timeout(Some(self.timeout))
                .map_err(|e| McuTransportError::BusError(e.to_string()))?;
            let reader_stream = stream
                .try_clone()
                .map_err(|e| McuTransportError::BusError(e.to_string()))?;
            *guard = Some(UnixClientConn {
                reader: BufReader::new(reader_stream),
                writer: stream,
            });
        }

        let conn = guard.as_mut().expect("conexão UDS inicializada");
        if let Err(err) = conn.writer.write_all(&payload) {
            *guard = None;
            return Err(map_io_error("escrita no socket Unix da MCU", err));
        }

        let mut line = String::new();
        match conn.reader.read_line(&mut line) {
            Ok(0) => {
                *guard = None;
                return Err(McuTransportError::Disconnected(
                    "processo MCU encerrou a conexão Unix (EOF)".into(),
                ));
            }
            Ok(_) => {}
            Err(err) => {
                *guard = None;
                return Err(map_io_error("leitura no socket Unix da MCU", err));
            }
        }

        serde_json::from_str::<McuRpcResponse>(line.trim()).map_err(|e| {
            *guard = None;
            McuTransportError::BusError(format!("resposta RPC inválida do processo MCU: {e}"))
        })
    }

    #[cfg(not(unix))]
    fn call_rpc(&self, _req: &McuRpcRequest) -> Result<McuRpcResponse, McuTransportError> {
        Err(McuTransportError::Disconnected(
            TransportError::UnsupportedPlatform.to_string(),
        ))
    }
}

#[cfg(unix)]
fn map_io_error(context: &str, err: std::io::Error) -> McuTransportError {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => {
            McuTransportError::Timeout(format!("timeout em {context}: {err}"))
        }
        _ => McuTransportError::Disconnected(format!("falha em {context}: {err}")),
    }
}

impl McuTransport for UnixSocketMcuTransport {
    fn health_check(&self) -> Result<(), McuTransportError> {
        match self.call_rpc(&McuRpcRequest::HealthCheck)? {
            McuRpcResponse::OkUnit => Ok(()),
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para HealthCheck: {other:?}"
            ))),
        }
    }

    fn joint_limits(&self) -> Result<[SafetyLimits; MCU_DOF_COUNT], McuTransportError> {
        match self.call_rpc(&McuRpcRequest::JointLimits)? {
            McuRpcResponse::OkJointLimits(list) => {
                if list.len() != MCU_DOF_COUNT {
                    return Err(McuTransportError::BusError(format!(
                        "MCU retornou {} limites articulares; esperado {MCU_DOF_COUNT}",
                        list.len()
                    )));
                }
                let mut out = [SafetyLimits::default(); MCU_DOF_COUNT];
                for (dst, src) in out.iter_mut().zip(list) {
                    *dst = src.into();
                }
                Ok(out)
            }
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para JointLimits: {other:?}"
            ))),
        }
    }

    fn watchdog_stage(&self) -> Result<WatchdogStage, McuTransportError> {
        match self.call_rpc(&McuRpcRequest::WatchdogStage)? {
            McuRpcResponse::OkWatchdogStage(raw) => decode_watchdog_stage(raw),
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para WatchdogStage: {other:?}"
            ))),
        }
    }

    fn authority_violations(&self) -> Result<u64, McuTransportError> {
        match self.call_rpc(&McuRpcRequest::AuthorityViolations)? {
            McuRpcResponse::OkU64(val) => Ok(val),
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para AuthorityViolations: {other:?}"
            ))),
        }
    }

    fn clamp_activations(&self) -> Result<u64, McuTransportError> {
        match self.call_rpc(&McuRpcRequest::ClampActivations)? {
            McuRpcResponse::OkU64(val) => Ok(val),
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para ClampActivations: {other:?}"
            ))),
        }
    }

    fn mcu_verifying_key(&self) -> Result<VerifyingKey, McuTransportError> {
        match self.call_rpc(&McuRpcRequest::McuVerifyingKey)? {
            McuRpcResponse::OkVerifyingKey(bytes) => {
                VerifyingKey::from_bytes(&bytes).map_err(|e| {
                    McuTransportError::BusError(format!("chave Ed25519 da MCU inválida: {e}"))
                })
            }
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para McuVerifyingKey: {other:?}"
            ))),
        }
    }

    fn uptime_ms(&self) -> Result<u64, McuTransportError> {
        match self.call_rpc(&McuRpcRequest::UptimeMs)? {
            McuRpcResponse::OkU64(val) => Ok(val),
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para UptimeMs: {other:?}"
            ))),
        }
    }

    fn send_control_frame(
        &self,
        frame: &CanFdIntentFrame,
        now_ns: i64,
    ) -> Result<WatchdogStage, McuTransportError> {
        let req = McuRpcRequest::SendControlFrame {
            frame: WireCanFdIntentFrame::from(frame),
            now_ns,
        };
        match self.call_rpc(&req)? {
            McuRpcResponse::OkWatchdogStage(raw) => decode_watchdog_stage(raw),
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para SendControlFrame: {other:?}"
            ))),
        }
    }

    fn tick_watchdog(&self, now_ns: i64) -> Result<WatchdogStage, McuTransportError> {
        match self.call_rpc(&McuRpcRequest::TickWatchdog { now_ns })? {
            McuRpcResponse::OkWatchdogStage(raw) => decode_watchdog_stage(raw),
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para TickWatchdog: {other:?}"
            ))),
        }
    }

    fn execute_actuation_cycle(
        &self,
        frame: &CanFdIntentFrame,
        requested: &[JointActuationCommand; MCU_DOF_COUNT],
        now_ns: i64,
    ) -> Result<(CycleOutcome, [ClampedJointCommand; MCU_DOF_COUNT]), McuTransportError> {
        let req = McuRpcRequest::ExecuteActuationCycle {
            frame: WireCanFdIntentFrame::from(frame),
            requested: requested
                .iter()
                .copied()
                .map(WireJointActuationCommand::from)
                .collect(),
            now_ns,
        };
        match self.call_rpc(&req)? {
            McuRpcResponse::OkCycleOutcome { outcome, clamped } => {
                if clamped.len() != MCU_DOF_COUNT {
                    return Err(McuTransportError::BusError(format!(
                        "MCU retornou {} juntas limitadas; esperado {MCU_DOF_COUNT}",
                        clamped.len()
                    )));
                }
                let decoded_outcome = CycleOutcome::try_from(outcome)?;
                let mut out = [ClampedJointCommand::default(); MCU_DOF_COUNT];
                for (dst, src) in out.iter_mut().zip(clamped) {
                    *dst = ClampedJointCommand::try_from(src)?;
                }
                Ok((decoded_outcome, out))
            }
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para ExecuteActuationCycle: {other:?}"
            ))),
        }
    }
}

impl McuSafetyPlaneClient<UnixSocketMcuTransport> {
    /// Constrói um cliente de produção da MCU sobre socket Unix `0o600` com `PeerUidPolicy`
    /// e chaves Ed25519 carregadas explicitamente (sem chaves fixas).
    pub fn connect_unix(
        socket_path: impl Into<PathBuf>,
        timeout: Duration,
        peer_uid_policy: PeerUidPolicy,
        governance_signing_key: SigningKey,
        mcu_verifying_key: VerifyingKey,
        policy_digest: [u8; 32],
        token_ttl_ms: u64,
    ) -> Self {
        let transport = Arc::new(UnixSocketMcuTransport::new(
            socket_path,
            timeout,
            peer_uid_policy,
        ));
        Self::with_transport(
            transport,
            governance_signing_key,
            mcu_verifying_key,
            policy_digest,
            token_ttl_ms,
        )
    }

    /// Constrói um cliente de produção da MCU carregando obrigatoriamente as chaves Ed25519
    /// via `arkhe-safety-transport` (`load_required_signing_key` e `load_required_verifying_key`).
    ///
    /// Falha fechado se qualquer chave estiver ausente ou inválida.
    pub fn connect_unix_from_env(
        socket_path: impl Into<PathBuf>,
        timeout: Duration,
        peer_uid_policy: PeerUidPolicy,
        policy_digest: [u8; 32],
        token_ttl_ms: u64,
    ) -> Result<Self, TransportError> {
        let governance_signing_key = load_required_signing_key(
            None,
            None,
            MCU_GOVERNANCE_SIGNING_KEY_HEX_ENV,
            MCU_GOVERNANCE_SIGNING_KEY_FILE_ENV,
        )?;
        let mcu_verifying_key = load_required_verifying_key(
            None,
            None,
            MCU_VERIFYING_KEY_HEX_ENV,
            MCU_VERIFYING_KEY_FILE_ENV,
        )?;
        Ok(Self::connect_unix(
            socket_path,
            timeout,
            peer_uid_policy,
            governance_signing_key,
            mcu_verifying_key,
            policy_digest,
            token_ttl_ms,
        ))
    }
}

#[cfg(unix)]
struct ServerMcuState {
    mcu: SafetyMcuController,
    last_now_ns: i64,
}

/// Servidor IPC isolado da MCU sobre socket Unix `0o600` autenticado via `SO_PEERCRED` (`CG-7`).
#[cfg(unix)]
pub struct UnixSocketMcuServer {
    state: Mutex<ServerMcuState>,
    peer_uid_policy: PeerUidPolicy,
}

#[cfg(unix)]
impl UnixSocketMcuServer {
    /// Cria o servidor da MCU iniciando em modo fail-closed (`WatchdogStage::DeEnergized`).
    pub fn new(
        joint_limits: [SafetyLimits; MCU_DOF_COUNT],
        mcu_signing_key: SigningKey,
        governance_verifying_key: VerifyingKey,
        peer_uid_policy: PeerUidPolicy,
    ) -> Self {
        let mcu = SafetyMcuController::new_stm32h7(
            joint_limits,
            mcu_signing_key,
            governance_verifying_key,
        );
        Self {
            state: Mutex::new(ServerMcuState {
                mcu,
                last_now_ns: 0,
            }),
            peer_uid_policy,
        }
    }

    /// Cria o servidor da MCU carregando obrigatoriamente as chaves Ed25519 via
    /// `arkhe-safety-transport` (fail-closed se ausentes).
    pub fn from_env(
        joint_limits: [SafetyLimits; MCU_DOF_COUNT],
        peer_uid_policy: PeerUidPolicy,
    ) -> Result<Self, TransportError> {
        let mcu_signing_key = load_required_signing_key(
            None,
            None,
            MCU_SERVER_SIGNING_KEY_HEX_ENV,
            MCU_SERVER_SIGNING_KEY_FILE_ENV,
        )?;
        let governance_verifying_key = load_required_verifying_key(
            None,
            None,
            MCU_SERVER_GOVERNANCE_VERIFYING_KEY_HEX_ENV,
            MCU_SERVER_GOVERNANCE_VERIFYING_KEY_FILE_ENV,
        )?;
        Ok(Self::new(
            joint_limits,
            mcu_signing_key,
            governance_verifying_key,
            peer_uid_policy,
        ))
    }

    /// Aplica o reset físico por chave externa de operador no processo da MCU.
    pub fn physical_key_reset_estop(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.mcu.physical_key_reset_estop();
            while guard.mcu.drain_next_audit_frame().is_some() {}
        }
    }

    /// Vincula o listener Unix com permissão estrita `0o600` via `arkhe-safety-transport`.
    pub fn bind_listener(socket_path: &Path) -> Result<tokio::net::UnixListener, TransportError> {
        arkhe_safety_transport::bind_restricted_unix_listener(socket_path)
    }

    /// Serve conexões autenticadas por `SO_PEERCRED` (`PeerUidPolicy`) no listener fornecido.
    pub async fn serve_listener(self: Arc<Self>, listener: tokio::net::UnixListener) {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let creds = match arkhe_safety_transport::read_peer_credentials(&stream) {
                Ok(c) => c,
                Err(_) => continue,
            };
            if self.peer_uid_policy.classify(creds.uid).is_err() {
                continue;
            }
            let server = Arc::clone(&self);
            tokio::spawn(async move {
                server.handle_connection(stream).await;
            });
        }
    }

    async fn handle_connection(self: Arc<Self>, stream: tokio::net::UnixStream) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();

        loop {
            line.clear();
            let Ok(bytes) = reader.read_line(&mut line).await else {
                break;
            };
            if bytes == 0 {
                break;
            }
            let resp = match serde_json::from_str::<McuRpcRequest>(line.trim()) {
                Ok(req) => self.handle_request(req),
                Err(e) => McuRpcResponse::Err(WireMcuError::BusError(format!(
                    "requisição RPC inválida: {e}"
                ))),
            };
            let Ok(mut encoded) = serde_json::to_vec(&resp) else {
                break;
            };
            encoded.push(b'\n');
            if write_half.write_all(&encoded).await.is_err() {
                break;
            }
        }
    }

    fn sync_clock_locked(guard: &mut ServerMcuState, now_ns: i64) {
        let delta_ns = now_ns.saturating_sub(guard.last_now_ns);
        if delta_ns > 0 {
            let delta_ms = (delta_ns as u64) / 1_000_000;
            if delta_ms > 0 {
                let bounded_ticks = delta_ms.min(2_005);
                guard.mcu.advance_hardware_timer_ms(bounded_ticks);
                guard.last_now_ns = now_ns;
                while guard.mcu.drain_next_audit_frame().is_some() {}
            }
        }
    }

    fn handle_request(&self, req: McuRpcRequest) -> McuRpcResponse {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(_) => {
                return McuRpcResponse::Err(WireMcuError::BusError(
                    "lock interno do servidor MCU envenenado".into(),
                ));
            }
        };

        match req {
            McuRpcRequest::HealthCheck => McuRpcResponse::OkUnit,
            McuRpcRequest::JointLimits => McuRpcResponse::OkJointLimits(
                guard
                    .mcu
                    .joint_limits()
                    .iter()
                    .copied()
                    .map(WireSafetyLimits::from)
                    .collect(),
            ),
            McuRpcRequest::WatchdogStage => {
                McuRpcResponse::OkWatchdogStage(guard.mcu.stage().as_u8())
            }
            McuRpcRequest::AuthorityViolations => {
                McuRpcResponse::OkU64(guard.mcu.authority_violations())
            }
            McuRpcRequest::ClampActivations => McuRpcResponse::OkU64(guard.mcu.clamp_activations()),
            McuRpcRequest::McuVerifyingKey => {
                McuRpcResponse::OkVerifyingKey(*guard.mcu.mcu_verifying_key().as_bytes())
            }
            McuRpcRequest::UptimeMs => McuRpcResponse::OkU64(guard.mcu.uptime_ms()),
            McuRpcRequest::SendControlFrame { frame, now_ns } => {
                let frame = match CanFdIntentFrame::try_from(frame) {
                    Ok(f) => f,
                    Err(McuTransportError::BusError(msg)) => {
                        return McuRpcResponse::Err(WireMcuError::BusError(msg));
                    }
                    Err(other) => {
                        return McuRpcResponse::Err(WireMcuError::BusError(format!("{other:?}")));
                    }
                };
                Self::sync_clock_locked(&mut guard, now_ns);
                let res = guard.mcu.handle_can_fd_frame(&frame);
                while guard.mcu.drain_next_audit_frame().is_some() {}
                match res {
                    Ok(stage) => McuRpcResponse::OkWatchdogStage(stage.as_u8()),
                    Err(err) => McuRpcResponse::Err(WireMcuError::from(err)),
                }
            }
            McuRpcRequest::TickWatchdog { now_ns } => {
                Self::sync_clock_locked(&mut guard, now_ns);
                McuRpcResponse::OkWatchdogStage(guard.mcu.stage().as_u8())
            }
            McuRpcRequest::ExecuteActuationCycle {
                frame,
                requested,
                now_ns,
            } => {
                if requested.len() != MCU_DOF_COUNT {
                    return McuRpcResponse::Err(WireMcuError::BusError(format!(
                        "vetor requested com {} juntas; esperado {MCU_DOF_COUNT}",
                        requested.len()
                    )));
                }
                let frame = match CanFdIntentFrame::try_from(frame) {
                    Ok(f) => f,
                    Err(McuTransportError::BusError(msg)) => {
                        return McuRpcResponse::Err(WireMcuError::BusError(msg));
                    }
                    Err(other) => {
                        return McuRpcResponse::Err(WireMcuError::BusError(format!("{other:?}")));
                    }
                };
                let mut req_arr = [JointActuationCommand::default(); MCU_DOF_COUNT];
                for (dst, src) in req_arr.iter_mut().zip(requested) {
                    *dst = src.into();
                }
                Self::sync_clock_locked(&mut guard, now_ns);
                let mut clamped_out = [ClampedJointCommand::default(); MCU_DOF_COUNT];
                let res = guard
                    .mcu
                    .execute_33dof_cycle(Some(&frame), &req_arr, &mut clamped_out);
                while guard.mcu.drain_next_audit_frame().is_some() {}
                match res {
                    Ok(outcome) => McuRpcResponse::OkCycleOutcome {
                        outcome: WireCycleOutcome::from(outcome),
                        clamped: clamped_out
                            .iter()
                            .copied()
                            .map(WireClampedJointCommand::from)
                            .collect(),
                    },
                    Err(err) => McuRpcResponse::Err(WireMcuError::from(err)),
                }
            }
        }
    }
}
