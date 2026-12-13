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
use crate::kill_switch_model::{evaluate_kill_switch, ObservedKillSwitch};
use arkhe_core::Digest32;
use arkhe_safety_shm::{
    joint_id_from_name, ActuatorCommandEnvelope, ShmRingProducer, PROTOCOL_VERSION,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Separação de domínio BLAKE3 para o vínculo canônico `(proposal_hash, state_hash, nonce, context_id)`.
pub const AAE_BINDING_DOMAIN: &[u8] = b"AKG:AAE:BINDING:v1\0";

/// Separação de domínio BLAKE3 para o MAC criptográfico do token de autorização.
pub const AAE_TOKEN_MAC_DOMAIN: &[u8] = b"AKG:AAE:TOKEN-MAC:v1\0";

/// Separação de domínio BLAKE3 para o digest assinado por Ed25519 do token de autorização.
pub const AAE_TOKEN_ED25519_DOMAIN: &[u8] = b"AKG:AAE:TOKEN-ED25519:v1\0";

/// Prefixo mágico para payloads explícitos de alvo cinemático (`encode_motion_payload`).
const MOTION_PAYLOAD_MAGIC: &[u8; 4] = b"AMOT";

/// Tamanho fixo do payload cinemático (`magic[4] + torque(f64) + velocity(f64) + position(f64) + mode(i8)`).
const MOTION_PAYLOAD_LEN: usize = 29;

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
    pub payload: Vec<u8>,
}

/// Comando validado e limitado pela `SafetyLayer` pré-token.
#[derive(Debug, Clone, PartialEq)]
pub struct SafeActuatorCommand {
    pub actuator_id: String,
    pub proposal_hash: Digest32,
    pub state_hash: Digest32,
    pub nonce: Digest32,
    pub context_id: Digest32,
    pub expires_at_ns: i64,
    pub ed25519_signature: Option<[u8; 64]>,
    pub requested_torque_ratio: f64,
    pub applied_torque_ratio: f64,
    pub torque_clamped: bool,
    pub payload: Vec<u8>,
}

/// Camada de segurança física executada obrigatoriamente antes da validação de token (AAE-4).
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
        if !proposal.requested_torque_ratio.is_finite() || proposal.requested_torque_ratio < 0.0 {
            return Err((
                BlockedCode::BlockedSafetyViolation,
                "razão de torque inválida ou negativa".into(),
            ));
        }
        let torque_clamped = proposal.requested_torque_ratio > self.max_torque_ratio;
        let applied_torque_ratio = if torque_clamped {
            self.max_torque_ratio
        } else {
            proposal.requested_torque_ratio
        };
        Ok(SafeActuatorCommand {
            actuator_id: proposal.actuator_id.clone(),
            proposal_hash: proposal.proposal_hash,
            state_hash: Digest32([0u8; 32]),
            nonce: proposal.nonce,
            context_id: proposal.context_id,
            expires_at_ns: 0,
            ed25519_signature: None,
            requested_torque_ratio: proposal.requested_torque_ratio,
            applied_torque_ratio,
            torque_clamped,
            payload: proposal.payload.clone(),
        })
    }
}

mod opt_sig64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(value: &Option<[u8; 64]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(bytes) => serializer.serialize_some(bytes.as_slice()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<[u8; 64]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<Vec<u8>>::deserialize(deserializer)?;
        match opt {
            None => Ok(None),
            Some(v) => {
                let arr: [u8; 64] = v.try_into().map_err(|_| {
                    serde::de::Error::custom("assinatura Ed25519 deve ter 64 bytes")
                })?;
                Ok(Some(arr))
            }
        }
    }
}

/// Token criptográfico vinculado à tupla `(proposal_hash, state_hash, nonce, context_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationToken {
    pub proposal_hash: Digest32,
    pub state_hash: Digest32,
    pub nonce: Digest32,
    pub context_id: Digest32,
    pub expires_at_ns: i64,
    pub mac: Digest32,
    #[serde(default, with = "opt_sig64")]
    pub ed25519_signature: Option<[u8; 64]>,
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

/// Calcula o digest canônico assinado por Ed25519 sobre `(binding, expires_at_ns)`.
pub fn compute_ed25519_token_digest(binding: Digest32, expires_at_ns: i64) -> Digest32 {
    let mut buf = [0u8; 40];
    buf[0..32].copy_from_slice(&binding.0);
    buf[32..40].copy_from_slice(&expires_at_ns.to_le_bytes());
    Digest32::blake3(AAE_TOKEN_ED25519_DOMAIN, &buf)
}

/// Calcula o MAC BLAKE3 autenticado para um token de autorização.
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
    fn verify_token_mac(&self, token: &AuthorizationToken) -> Result<(), AuthorizationStoreError>;
}

/// Implementação concorrente em memória de `AuthorizationStore` com chave simétrica BLAKE3
/// e controle explícito de saúde para testes de falha fail-closed (AAE-5).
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
            mac,
            ed25519_signature: None,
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

    fn verify_token_mac(&self, token: &AuthorizationToken) -> Result<(), AuthorizationStoreError> {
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

/// Implementação assimétrica Ed25519 de `AuthorizationStore` conforme a especificação
/// canônica de humanóide (`AAE-1`, `AAE-4`), com controle explícito de saúde (`AAE-5`).
pub struct Ed25519AuthorizationStore {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
    healthy: AtomicBool,
}

impl Ed25519AuthorizationStore {
    pub fn new(signing_key: SigningKey) -> Self {
        let verifying_key = signing_key.verifying_key();
        Self {
            signing_key,
            verifying_key,
            healthy: AtomicBool::new(true),
        }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    /// Emite um token assinado com Ed25519 vinculado a `(proposal_hash, state_hash, nonce, context_id, expires_at_ns)`.
    pub fn issue_token(
        &self,
        proposal_hash: Digest32,
        state_hash: Digest32,
        nonce: Digest32,
        context_id: Digest32,
        expires_at_ns: i64,
    ) -> AuthorizationToken {
        let binding = compute_action_binding(proposal_hash, state_hash, nonce, context_id);
        let digest = compute_ed25519_token_digest(binding, expires_at_ns);
        let sig = self.signing_key.sign(&digest.0);
        AuthorizationToken {
            proposal_hash,
            state_hash,
            nonce,
            context_id,
            expires_at_ns,
            mac: digest,
            ed25519_signature: Some(sig.to_bytes()),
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

    fn verify_token_mac(&self, token: &AuthorizationToken) -> Result<(), AuthorizationStoreError> {
        if !self.healthy.load(Ordering::Acquire) {
            return Err(AuthorizationStoreError::Unavailable(
                "ed25519_authorization_store indisponível ou corrompido".into(),
            ));
        }
        let Some(sig_bytes) = token.ed25519_signature else {
            return Err(AuthorizationStoreError::InvalidToken(
                "assinatura Ed25519 ausente no token de autorização".into(),
            ));
        };
        let binding = compute_action_binding(
            token.proposal_hash,
            token.state_hash,
            token.nonce,
            token.context_id,
        );
        let digest = compute_ed25519_token_digest(binding, token.expires_at_ns);
        let sig = Signature::from_bytes(&sig_bytes);
        self.verifying_key.verify(&digest.0, &sig).map_err(|_| {
            AuthorizationStoreError::InvalidToken("assinatura Ed25519 do token inválida".into())
        })
    }
}

/// Codifica alvos explícitos `(torque_nm, velocity_rad_s, position_rad, operation_mode)`
/// no payload de um `ActionProposal` para transporte pelo `ShmSafetyPlaneDispatcher`.
pub fn encode_motion_payload(
    target_torque_nm: f64,
    target_velocity_rad_s: f64,
    target_position_rad: f64,
    operation_mode: i8,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(MOTION_PAYLOAD_LEN);
    out.extend_from_slice(MOTION_PAYLOAD_MAGIC);
    out.extend_from_slice(&target_torque_nm.to_bits().to_le_bytes());
    out.extend_from_slice(&target_velocity_rad_s.to_bits().to_le_bytes());
    out.extend_from_slice(&target_position_rad.to_bits().to_le_bytes());
    out.push(operation_mode as u8);
    out
}

fn decode_motion_payload(payload: &[u8]) -> Option<(f64, f64, f64, i8)> {
    if payload.len() != MOTION_PAYLOAD_LEN || &payload[0..4] != MOTION_PAYLOAD_MAGIC {
        return None;
    }
    let torque = f64::from_bits(u64::from_le_bytes(payload[4..12].try_into().ok()?));
    let velocity = f64::from_bits(u64::from_le_bytes(payload[12..20].try_into().ok()?));
    let position = f64::from_bits(u64::from_le_bytes(payload[20..28].try_into().ok()?));
    let mode = payload[28] as i8;
    Some((torque, velocity, position, mode))
}

/// Despachante de produção para `AuthorizedActionExecutor` que escreve envelopes binários
/// assinados com Ed25519 no anel lock-free `ShmActuatorRing` consumido pelo `arkhe-safety-daemon`.
///
/// Mantém o processo cognitivo Arkhe sem qualquer acesso direto a sockets EtherCAT
/// ou ao `NonBlockingBusMailbox`, e preserva `#![deny(unsafe_code)]` em `arkhe-kernel`.
pub struct ShmSafetyPlaneDispatcher {
    producer: Mutex<ShmRingProducer>,
    signing_key: SigningKey,
    nominal_torque_scale_nm: f64,
    dispatched_count: AtomicUsize,
}

impl ShmSafetyPlaneDispatcher {
    /// Cria um despachante sobre um `ShmRingProducer` já aberto.
    pub fn new(producer: ShmRingProducer, signing_key: SigningKey) -> Self {
        Self {
            producer: Mutex::new(producer),
            signing_key,
            nominal_torque_scale_nm: 60.0,
            dispatched_count: AtomicUsize::new(0),
        }
    }

    /// Define a escala nominal de torque (N·m) aplicada sobre `applied_torque_ratio` quando o
    /// payload não declara alvos cinemáticos explícitos via `encode_motion_payload`.
    pub fn with_torque_scale_nm(mut self, scale_nm: f64) -> Self {
        if scale_nm.is_finite() && scale_nm > 0.0 {
            self.nominal_torque_scale_nm = scale_nm;
        }
        self
    }

    /// Executa o handshake autenticado por `SO_PEERCRED` sobre o socket Unix do
    /// `arkhe-safety-daemon` e mapeia a região `ShmActuatorRing` retornada.
    #[cfg(unix)]
    pub fn connect_with_handshake(
        socket_path: &Path,
        signing_key: SigningKey,
    ) -> Result<Self, String> {
        use std::os::unix::net::UnixStream;

        #[derive(serde::Serialize)]
        struct HandshakeCmd {
            command: &'static str,
            protocol_version: u16,
            producer_pid: u32,
        }

        #[derive(serde::Deserialize)]
        struct HandshakeRespEnvelope {
            ok: bool,
            code: String,
            #[serde(default)]
            shm_handshake: Option<arkhe_safety_shm::ShmHandshakeResponse>,
            #[serde(default)]
            error: Option<String>,
        }

        let mut stream = UnixStream::connect(socket_path)
            .map_err(|e| format!("falha ao conectar ao socket do safety daemon: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

        let cmd = HandshakeCmd {
            command: "shm_handshake",
            protocol_version: PROTOCOL_VERSION,
            producer_pid: std::process::id(),
        };
        let mut req = serde_json::to_vec(&cmd).map_err(|e| e.to_string())?;
        req.push(b'\n');
        stream
            .write_all(&req)
            .map_err(|e| format!("falha ao enviar handshake SHM: {e}"))?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let read_bytes = reader
            .read_line(&mut line)
            .map_err(|e| format!("falha ao ler resposta do handshake SHM: {e}"))?;
        if read_bytes == 0 {
            return Err("safety daemon encerrou conexão durante handshake SHM".into());
        }

        let resp: HandshakeRespEnvelope = serde_json::from_str(line.trim())
            .map_err(|e| format!("resposta de handshake SHM inválida: {e}"))?;
        if !resp.ok {
            return Err(format!(
                "handshake SHM rejeitado ({}): {}",
                resp.code,
                resp.error.unwrap_or_default()
            ));
        }
        let hs = resp
            .shm_handshake
            .ok_or_else(|| "safety daemon não retornou metadados shm_handshake".to_owned())?;
        if hs.protocol_version != PROTOCOL_VERSION {
            return Err(format!(
                "versão de protocolo SHM incompatível: {} != {}",
                hs.protocol_version, PROTOCOL_VERSION
            ));
        }
        let producer = ShmRingProducer::open(&hs.shm_path)
            .map_err(|e| format!("falha ao abrir anel SHM {}: {e}", hs.shm_path))?;
        Ok(Self::new(producer, signing_key))
    }

    pub fn dispatched_count(&self) -> usize {
        self.dispatched_count.load(Ordering::Acquire)
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }
}

impl ActuatorDispatcher for ShmSafetyPlaneDispatcher {
    fn dispatch(&self, command: &SafeActuatorCommand) -> Result<Vec<u8>, String> {
        let joint_id = joint_id_from_name(&command.actuator_id).ok_or_else(|| {
            format!(
                "identificador de junta desconhecido para envelope SHM: {}",
                command.actuator_id
            )
        })?;

        let (torque_nm, velocity_rad_s, position_rad, mode) =
            decode_motion_payload(&command.payload).unwrap_or((
                command.applied_torque_ratio * self.nominal_torque_scale_nm,
                0.0,
                0.0,
                8,
            ));

        let mut envelope = ActuatorCommandEnvelope::new_unsigned(
            joint_id,
            mode,
            torque_nm,
            velocity_rad_s,
            position_rad,
            command.proposal_hash.0,
            command.state_hash.0,
            command.nonce.0,
            command.context_id.0,
            command.expires_at_ns,
        );
        envelope.sign(&self.signing_key);

        let guard = self
            .producer
            .lock()
            .map_err(|_| "lock do produtor SHM envenenado".to_owned())?;
        guard
            .try_push(&envelope)
            .map_err(|e| format!("falha ao enfileirar envelope no ShmActuatorRing: {e}"))?;
        self.dispatched_count.fetch_add(1, Ordering::Release);
        Ok(Vec::new())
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
    safety_layer: SafetyLayer,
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
        safety_layer: SafetyLayer,
        authorization_store: A,
        dispatcher: D,
    ) -> Result<Self, String> {
        Self::open(
            HybridNonceWalConfig::halted(nonce_db_path),
            safety_layer,
            authorization_store,
            dispatcher,
        )
    }

    /// Abre o executor hidratando a tabela concorrente em memória a partir de `nonce_db_path`.
    pub fn open(
        config: HybridNonceWalConfig,
        safety_layer: SafetyLayer,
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
            safety_layer,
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

    pub fn safety_layer(&self) -> SafetyLayer {
        self.safety_layer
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

        // Etapa 1: SafetyLayer executada OBRIGATORIAMENTE antes da validação de token (AAE-4).
        let mut safe_command = match self.safety_layer.enforce(proposal) {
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

        if let Err(err) = self.authorization_store.verify_token_mac(token) {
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

        // Etapa 4: Despacho do comando já limitado pela SafetyLayer com vínculo criptográfico.
        safe_command.state_hash = observed_state_hash;
        safe_command.expires_at_ns = token.expires_at_ns;
        safe_command.ed25519_signature = token.ed25519_signature;
        match self.dispatcher.dispatch(&safe_command) {
            Ok(actuator_response) => ExecutionDecision::Approved(ExecutionReceipt {
                binding,
                requested_torque_ratio: safe_command.requested_torque_ratio,
                applied_torque_ratio: safe_command.applied_torque_ratio,
                torque_clamped: safe_command.torque_clamped,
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
