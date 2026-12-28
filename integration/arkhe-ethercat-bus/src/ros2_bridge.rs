//! Ponte ROS 2 fail-closed (`ros2_bridge.rs`):
//! - Publicação estritamente read-only de telemetria (`/joint_states`, `/imu`, `/tf`, `/arkhe/safety_state`).
//! - Bloqueio fail-closed de qualquer comando entrante de tópico ROS 2 que não passe pela
//!   validação criptográfica do `AuthorizedActionExecutor` (`ProceedToken` Ed25519) e pelos
//!   clamps/interlocks do `SafetyPlane33Dof` (rejeitando `NaN`, timestamp obsoleto `> 10 ms`
//!   ou ausência/invalidez de token de autorização).

use crate::actuators::JointCommand;
use crate::mcap_ros2::{
    build_imu_message, build_joint_states_message, build_safety_state_message, FoxgloveImuMessage,
    FoxgloveJointStatesMessage, FoxgloveQuaternion, FoxgloveTimestamp, FoxgloveVector3,
    SafetyPlaneStateMessage, TelemetrySampleBundle,
};
use arkhe_safety_core::{
    ClampedJointCommand, JointActuationCommand, SafetyPlane33Dof, SafetyRejection, WatchdogStage,
    DOF_COUNT,
};
use arkhe_safety_mcu::ProceedToken;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};
use thiserror::Error;

/// Idade máxima permitida para comandos entrantes de tópicos ROS 2 (10 ms em nanossegundos).
pub const MAX_ROS2_COMMAND_AGE_NS: u64 = 10_000_000;

/// TTL máximo padrão (em milissegundos) permitido para retenção anti-replay de nonces de `ProceedToken`.
pub const DEFAULT_ROS2_NONCE_TTL_MS: u64 = 1_000;

/// Capacidade máxima rígida de nonces anti-replay ativos em memória na ponte ROS 2.
pub const MAX_ACTIVE_ROS2_NONCES: usize = 16_384;

/// Configuração da ponte ROS 2 fail-closed com tetos rígidos de segurança e memória.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ros2BridgeConfig {
    /// Janela máxima de frescor de comando em nanossegundos (limitada a [`MAX_ROS2_COMMAND_AGE_NS`]).
    pub max_command_age_ns: u64,
    /// Capacidade máxima de nonces ativos simultaneamente no cache anti-replay
    /// (limitada a [`MAX_ACTIVE_ROS2_NONCES`]).
    pub max_active_nonces: usize,
}

impl Default for Ros2BridgeConfig {
    fn default() -> Self {
        Self {
            max_command_age_ns: MAX_ROS2_COMMAND_AGE_NS,
            max_active_nonces: MAX_ACTIVE_ROS2_NONCES,
        }
    }
}

impl Ros2BridgeConfig {
    /// Retorna a janela máxima de frescor limitada ao teto rígido [`MAX_ROS2_COMMAND_AGE_NS`].
    pub const fn effective_max_command_age_ns(self) -> u64 {
        if self.max_command_age_ns > MAX_ROS2_COMMAND_AGE_NS {
            MAX_ROS2_COMMAND_AGE_NS
        } else {
            self.max_command_age_ns
        }
    }

    /// Retorna a capacidade máxima de nonces limitada ao teto rígido [`MAX_ACTIVE_ROS2_NONCES`].
    pub const fn effective_max_active_nonces(self) -> usize {
        if self.max_active_nonces > MAX_ACTIVE_ROS2_NONCES {
            MAX_ACTIVE_ROS2_NONCES
        } else {
            self.max_active_nonces
        }
    }
}
/// Tópico ROS 2 de transformações geométricas (`/tf`).
pub const TOPIC_TF: &str = "/tf";

/// Prefixo de separação de domínio BLAKE3 para o `intent_digest` de comandos ROS 2.
pub const ROS2_COMMAND_INTENT_DOMAIN: &[u8] = b"AKG:ROS2:CMD_INTENT:v1\0";

/// Tópicos ROS 2 publicados em modo estritamente read-only pela ponte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Ros2Topic {
    JointStates,
    Imu,
    Tf,
    SafetyState,
}

impl Ros2Topic {
    /// Retorna o nome canônico do tópico ROS 2.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::JointStates => "/joint_states",
            Self::Imu => "/imu",
            Self::Tf => "/tf",
            Self::SafetyState => "/arkhe/safety_state",
        }
    }
}

/// Transformação geométrica simplificada publicada no tópico `/tf`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ros2TfTransform {
    pub timestamp: FoxgloveTimestamp,
    pub parent_frame_id: String,
    pub child_frame_id: String,
    pub translation: FoxgloveVector3,
    pub rotation: FoxgloveQuaternion,
}

/// Carga útil tipada publicada em modo read-only pela ponte ROS 2.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Ros2TelemetryPayload {
    JointStates(FoxgloveJointStatesMessage),
    Imu(FoxgloveImuMessage),
    Tf(Ros2TfTransform),
    SafetyState(SafetyPlaneStateMessage),
}

/// Quadro de telemetria publicado em modo read-only em um tópico ROS 2.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ros2PublishedFrame {
    pub topic: Ros2Topic,
    pub publish_time_ns: u64,
    pub payload: Ros2TelemetryPayload,
}

/// Comando externo recebido de um tópico ROS 2 sujeito à barreira fail-closed.
#[derive(Debug, Clone)]
pub struct IncomingRos2Command {
    /// Tópico de origem do comando ROS 2 (ex.: `"/joint_trajectory_controller/commands"`).
    pub source_topic: String,
    /// Sequência monotônica da mensagem recebida.
    pub sequence: u64,
    /// Carimbo temporal de geração do comando em nanossegundos monotônicos.
    pub timestamp_ns: u64,
    /// Tempo decorrido desde o último heartbeat válido no `SafetyPlane33Dof` (ms).
    pub elapsed_since_heartbeat_ms: u64,
    /// Token Ed25519 emitido pelo `AuthorizedActionExecutor`; obrigatório (fail-closed se `None`).
    pub proceed_token: Option<ProceedToken>,
    /// Vetor de comandos articulares para os 33 DOF.
    pub commands: Vec<JointCommand>,
}

/// Comando validado criptograficamente e submetido aos clamps pré-PWM do [`SafetyPlane33Dof`].
#[derive(Debug, Clone, PartialEq)]
pub struct AuthorizedCommand {
    pub source_topic: String,
    pub sequence: u64,
    pub intent_digest: [u8; 32],
    pub token_nonce: u64,
    pub watchdog_stage: WatchdogStage,
    pub clamped_joints_count: usize,
    pub clamped_commands: [ClampedJointCommand; DOF_COUNT],
}

/// Motivo explícito de rejeição fail-closed pela fronteira ROS 2.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BridgeRejectReason {
    #[error("tópico de comando ROS 2 vazio ou inválido")]
    InvalidSourceTopic,
    #[error("esperados exatamente {expected} comandos articulares, recebidos {actual}")]
    InvalidJointCount { expected: usize, actual: usize },
    #[error("comando ROS 2 contém valor não finito (NaN/Inf) na junta de índice {joint_index}")]
    NonFiniteCommand { joint_index: usize },
    #[error("comando ROS 2 obsoleto: idade {age_ns} ns excede o limite de {max_age_ns} ns")]
    StaleTimestamp { age_ns: u64, max_age_ns: u64 },
    #[error("timestamp do comando ROS 2 está no futuro ({command_ns} ns > {now_ns} ns)")]
    FutureTimestamp { command_ns: u64, now_ns: u64 },
    #[error("comando ROS 2 rejeitado fail-closed por ausência de ProceedToken de autorização")]
    MissingAuthorizationToken,
    #[error("intent_digest do ProceedToken diverge do payload do comando ROS 2")]
    IntentDigestMismatch,
    #[error("ProceedToken expirado (now_ms={now_ms}, expires_at_ms={expires_at_ms})")]
    ExpiredAuthorizationToken { now_ms: u64, expires_at_ms: u64 },
    #[error(
        "TTL do ProceedToken excede o TTL uniforme configurado na ponte (now_ms={now_ms}, expires_at_ms={expires_at_ms}, max_ttl_ms={max_ttl_ms})"
    )]
    AuthorizationTokenTtlExceeded {
        now_ms: u64,
        expires_at_ms: u64,
        max_ttl_ms: u64,
    },
    #[error("assinatura Ed25519 do ProceedToken inválida")]
    InvalidAuthorizationToken,
    #[error("nonce {nonce} do ProceedToken já foi consumido (proteção anti-replay)")]
    ReplayedAuthorizationNonce { nonce: u64 },
    #[error("cache anti-replay de nonces ROS 2 saturado ({active}/{max} entradas ativas): rejeição fail-closed")]
    NonceCacheSaturated { active: usize, max: usize },
    #[error("E-stop físico ativo no SafetyPlane33Dof (bloqueio irrevogável)")]
    HardwareEStopActive,
    #[error("SafetyPlane33Dof em estado DeEnergized: atuação bloqueada fail-closed")]
    SafetyPlaneDeEnergized,
    #[error("telemetria inválida para publicação read-only: {detail}")]
    InvalidTelemetrySnapshot { detail: String },
}

/// Contrato da fronteira ROS 2 com publicação read-only e ingestão de comandos fail-closed.
pub trait Ros2BridgeBoundary {
    /// Publica um snapshot de telemetria nos tópicos read-only (`/joint_states`, `/imu`, `/tf`, `/arkhe/safety_state`).
    fn publish_telemetry(
        &mut self,
        sample: &TelemetrySampleBundle,
    ) -> Result<Vec<Ros2PublishedFrame>, BridgeRejectReason>;

    /// Avalia um comando externo de tópico ROS 2 em modo estritamente fail-closed.
    ///
    /// Só retorna `Ok(AuthorizedCommand)` quando o comando é finito, fresco (`<= 10 ms`),
    /// possui `ProceedToken` Ed25519 válido/não-replayed vinculado ao payload e é aprovado
    /// pelo [`SafetyPlane33Dof`].
    fn ingest_external_command(
        &mut self,
        command: &IncomingRos2Command,
        now_ns: u64,
    ) -> Result<AuthorizedCommand, BridgeRejectReason>;
}

/// Calcula o digest determinístico BLAKE3 vinculando o payload do comando ROS 2 ao `ProceedToken`.
pub fn compute_ros2_command_intent_digest(
    source_topic: &str,
    sequence: u64,
    timestamp_ns: u64,
    commands: &[JointCommand],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ROS2_COMMAND_INTENT_DOMAIN);
    hasher.update(&(source_topic.len() as u32).to_le_bytes());
    hasher.update(source_topic.as_bytes());
    hasher.update(&sequence.to_le_bytes());
    hasher.update(&timestamp_ns.to_le_bytes());
    hasher.update(&(commands.len() as u32).to_le_bytes());
    for cmd in commands {
        hasher.update(&cmd.target_position_rad.to_bits().to_le_bytes());
        hasher.update(&cmd.target_velocity_rad_s.to_bits().to_le_bytes());
        hasher.update(&cmd.target_torque_nm.to_bits().to_le_bytes());
        hasher.update(&[cmd.mode as u8]);
    }
    *hasher.finalize().as_bytes()
}

/// Cache anti-replay limitado em memória e auto-podável por `expires_at_ms`.
///
/// Mantém o invariante `active.len() == expirations.len() <= max_entries`:
/// - Consulta de replay em `O(1)` esperado via `HashSet<u64>`.
/// - Poda ordenada (mesmo com TTLs heterogêneos) em `O(log K)` amortizado via min-heap
///   `BinaryHeap<Reverse<(u64, u64)>>`.
/// - Consumo de memória estritamente limitado a `O(K)` (`K <= MAX_ACTIVE_ROS2_NONCES`).
struct BoundedNonceReplayCache {
    active: HashSet<u64>,
    expirations: BinaryHeap<Reverse<(u64, u64)>>,
    max_entries: usize,
}

impl BoundedNonceReplayCache {
    fn new(max_entries: usize) -> Self {
        Self {
            active: HashSet::new(),
            expirations: BinaryHeap::new(),
            max_entries: max_entries.min(MAX_ACTIVE_ROS2_NONCES),
        }
    }

    fn len(&self) -> usize {
        self.active.len()
    }

    fn max_entries(&self) -> usize {
        self.max_entries
    }

    fn set_max_entries(&mut self, max_entries: usize) {
        self.max_entries = max_entries.min(MAX_ACTIVE_ROS2_NONCES);
    }

    /// Poda todos os nonces expirados (`expires_at_ms <= now_ms`) do topo do min-heap.
    fn prune_expired(&mut self, now_ms: u64) {
        while let Some(&Reverse((expires_at_ms, nonce))) = self.expirations.peek() {
            if expires_at_ms <= now_ms {
                self.expirations.pop();
                self.active.remove(&nonce);
            } else {
                break;
            }
        }
    }

    /// Poda entradas expiradas e valida admissibilidade fail-closed (anti-replay e capacidade).
    fn check_admissible(&mut self, nonce: u64, now_ms: u64) -> Result<(), BridgeRejectReason> {
        self.prune_expired(now_ms);
        if self.active.contains(&nonce) {
            return Err(BridgeRejectReason::ReplayedAuthorizationNonce { nonce });
        }
        if self.active.len() >= self.max_entries {
            return Err(BridgeRejectReason::NonceCacheSaturated {
                active: self.active.len(),
                max: self.max_entries,
            });
        }
        Ok(())
    }

    /// Insere um nonce aprovado no conjunto ativo e no min-heap de expiração.
    fn insert(&mut self, nonce: u64, expires_at_ms: u64) -> Result<(), BridgeRejectReason> {
        if self.active.contains(&nonce) {
            return Err(BridgeRejectReason::ReplayedAuthorizationNonce { nonce });
        }
        if self.active.len() >= self.max_entries {
            return Err(BridgeRejectReason::NonceCacheSaturated {
                active: self.active.len(),
                max: self.max_entries,
            });
        }
        self.active.insert(nonce);
        self.expirations.push(Reverse((expires_at_ms, nonce)));
        Ok(())
    }
}

/// Implementação fail-closed da ponte ROS 2:
/// - Publica telemetria read-only (`/joint_states`, `/imu`, `/tf`, `/arkhe/safety_state`).
/// - Bloqueia qualquer comando externo que não apresente `ProceedToken` Ed25519 válido do
///   `AuthorizedActionExecutor`, frescor `<= 10 ms`, finitude de todos os 33 DOF e aprovação
///   do [`SafetyPlane33Dof`].
pub struct FailClosedRos2Bridge {
    governance_verifying_key: VerifyingKey,
    safety_plane: SafetyPlane33Dof,
    max_command_age_ns: u64,
    nonce_ttl_ms: u64,
    nonce_cache: BoundedNonceReplayCache,
    published_frames_count: u64,
    accepted_commands_count: u64,
    rejected_commands_count: u64,
}

impl FailClosedRos2Bridge {
    /// Cria uma ponte ROS 2 fail-closed com a chave verificadora do `AuthorizedActionExecutor`
    /// e o [`SafetyPlane33Dof`] imutável de 33 DOF.
    pub fn new(governance_verifying_key: VerifyingKey, safety_plane: SafetyPlane33Dof) -> Self {
        Self::with_config(
            governance_verifying_key,
            safety_plane,
            Ros2BridgeConfig::default(),
        )
    }

    /// Cria uma ponte ROS 2 fail-closed com [`Ros2BridgeConfig`] explícita, respeitando
    /// os tetos rígidos [`MAX_ROS2_COMMAND_AGE_NS`] e [`MAX_ACTIVE_ROS2_NONCES`].
    pub fn with_config(
        governance_verifying_key: VerifyingKey,
        safety_plane: SafetyPlane33Dof,
        config: Ros2BridgeConfig,
    ) -> Self {
        Self {
            governance_verifying_key,
            safety_plane,
            max_command_age_ns: config.effective_max_command_age_ns(),
            nonce_ttl_ms: DEFAULT_ROS2_NONCE_TTL_MS,
            nonce_cache: BoundedNonceReplayCache::new(config.effective_max_active_nonces()),
            published_frames_count: 0,
            accepted_commands_count: 0,
            rejected_commands_count: 0,
        }
    }

    /// Ajusta a janela máxima de frescor de comando (limitada ao teto de [`MAX_ROS2_COMMAND_AGE_NS`]).
    pub fn with_max_command_age_ns(mut self, max_age_ns: u64) -> Self {
        self.max_command_age_ns = max_age_ns.min(MAX_ROS2_COMMAND_AGE_NS);
        self
    }

    /// Fixa o TTL máximo (em milissegundos) aceito para nonces de `ProceedToken` admitidos pela ponte.
    pub fn with_nonce_ttl_ms(mut self, nonce_ttl_ms: u64) -> Self {
        self.nonce_ttl_ms = nonce_ttl_ms;
        self
    }

    /// Ajusta a capacidade máxima de nonces anti-replay ativos (limitada ao teto de [`MAX_ACTIVE_ROS2_NONCES`]).
    pub fn with_max_active_nonces(mut self, max_active_nonces: usize) -> Self {
        self.nonce_cache.set_max_entries(max_active_nonces);
        self
    }

    /// TTL máximo (em milissegundos) configurado para retenção de nonces na ponte.
    pub fn nonce_ttl_ms(&self) -> u64 {
        self.nonce_ttl_ms
    }

    /// Quantidade atual de nonces anti-replay ativos mantidos em memória.
    pub fn active_nonce_count(&self) -> usize {
        self.nonce_cache.len()
    }

    /// Alias compatível para [`Self::active_nonce_count`].
    pub fn active_nonces_count(&self) -> usize {
        self.active_nonce_count()
    }

    /// Capacidade máxima efetiva de nonces anti-replay ativos na ponte.
    pub fn max_active_nonces(&self) -> usize {
        self.nonce_cache.max_entries()
    }

    /// Acesso somente leitura ao [`SafetyPlane33Dof`] embarcado.
    pub fn safety_plane(&self) -> &SafetyPlane33Dof {
        &self.safety_plane
    }

    /// Acesso mutável ao [`SafetyPlane33Dof`] embarcado (ex.: disparo de E-stop físico em bancada).
    pub fn safety_plane_mut(&mut self) -> &mut SafetyPlane33Dof {
        &mut self.safety_plane
    }

    /// Total de quadros read-only publicados nos tópicos ROS 2.
    pub fn published_frames_count(&self) -> u64 {
        self.published_frames_count
    }

    /// Total de comandos externos aprovados após validação criptográfica + `SafetyPlane33Dof`.
    pub fn accepted_commands_count(&self) -> u64 {
        self.accepted_commands_count
    }

    /// Total de comandos externos rejeitados em modo fail-closed.
    pub fn rejected_commands_count(&self) -> u64 {
        self.rejected_commands_count
    }

    fn reject(
        &mut self,
        reason: BridgeRejectReason,
    ) -> Result<AuthorizedCommand, BridgeRejectReason> {
        self.rejected_commands_count = self.rejected_commands_count.saturating_add(1);
        Err(reason)
    }
}

impl Ros2BridgeBoundary for FailClosedRos2Bridge {
    fn publish_telemetry(
        &mut self,
        sample: &TelemetrySampleBundle,
    ) -> Result<Vec<Ros2PublishedFrame>, BridgeRejectReason> {
        let joint_msg = build_joint_states_message(sample).map_err(|err| {
            BridgeRejectReason::InvalidTelemetrySnapshot {
                detail: err.to_string(),
            }
        })?;
        let imu_msg =
            match sample.imu.as_ref() {
                Some(imu) => Some(build_imu_message(imu, sample.publish_time_ns).map_err(
                    |err| BridgeRejectReason::InvalidTelemetrySnapshot {
                        detail: err.to_string(),
                    },
                )?),
                None => None,
            };
        let safety_msg = build_safety_state_message(sample);

        let rotation = imu_msg
            .as_ref()
            .map(|imu| imu.orientation)
            .unwrap_or(FoxgloveQuaternion::IDENTITY);
        let tf_msg = Ros2TfTransform {
            timestamp: FoxgloveTimestamp::from_nanos(sample.publish_time_ns),
            parent_frame_id: "world".to_string(),
            child_frame_id: "pelvis".to_string(),
            translation: FoxgloveVector3 {
                x: 0.0,
                y: 0.0,
                z: 0.0,
            },
            rotation,
        };

        let mut frames = Vec::with_capacity(4);
        frames.push(Ros2PublishedFrame {
            topic: Ros2Topic::JointStates,
            publish_time_ns: sample.publish_time_ns,
            payload: Ros2TelemetryPayload::JointStates(joint_msg),
        });
        if let Some(imu) = imu_msg {
            frames.push(Ros2PublishedFrame {
                topic: Ros2Topic::Imu,
                publish_time_ns: sample.publish_time_ns,
                payload: Ros2TelemetryPayload::Imu(imu),
            });
        }
        frames.push(Ros2PublishedFrame {
            topic: Ros2Topic::Tf,
            publish_time_ns: sample.publish_time_ns,
            payload: Ros2TelemetryPayload::Tf(tf_msg),
        });
        frames.push(Ros2PublishedFrame {
            topic: Ros2Topic::SafetyState,
            publish_time_ns: sample.publish_time_ns,
            payload: Ros2TelemetryPayload::SafetyState(safety_msg),
        });

        self.published_frames_count = self
            .published_frames_count
            .saturating_add(frames.len() as u64);
        Ok(frames)
    }

    fn ingest_external_command(
        &mut self,
        command: &IncomingRos2Command,
        now_ns: u64,
    ) -> Result<AuthorizedCommand, BridgeRejectReason> {
        if command.source_topic.trim().is_empty() {
            return self.reject(BridgeRejectReason::InvalidSourceTopic);
        }

        if command.commands.len() != DOF_COUNT {
            return self.reject(BridgeRejectReason::InvalidJointCount {
                expected: DOF_COUNT,
                actual: command.commands.len(),
            });
        }

        for (idx, cmd) in command.commands.iter().enumerate() {
            if !cmd.target_position_rad.is_finite()
                || !cmd.target_velocity_rad_s.is_finite()
                || !cmd.target_torque_nm.is_finite()
            {
                return self.reject(BridgeRejectReason::NonFiniteCommand { joint_index: idx });
            }
        }

        if command.timestamp_ns > now_ns {
            return self.reject(BridgeRejectReason::FutureTimestamp {
                command_ns: command.timestamp_ns,
                now_ns,
            });
        }

        let age_ns = now_ns - command.timestamp_ns;
        if age_ns > self.max_command_age_ns {
            return self.reject(BridgeRejectReason::StaleTimestamp {
                age_ns,
                max_age_ns: self.max_command_age_ns,
            });
        }

        let Some(token) = command.proceed_token else {
            return self.reject(BridgeRejectReason::MissingAuthorizationToken);
        };

        let expected_digest = compute_ros2_command_intent_digest(
            &command.source_topic,
            command.sequence,
            command.timestamp_ns,
            &command.commands,
        );
        if token.intent_digest != expected_digest {
            return self.reject(BridgeRejectReason::IntentDigestMismatch);
        }

        let now_ms = now_ns / 1_000_000;
        if now_ms >= token.expires_at_ms {
            return self.reject(BridgeRejectReason::ExpiredAuthorizationToken {
                now_ms,
                expires_at_ms: token.expires_at_ms,
            });
        }

        let uniform_expires_at_ms = now_ms.saturating_add(self.nonce_ttl_ms);
        if token.expires_at_ms > uniform_expires_at_ms {
            return self.reject(BridgeRejectReason::AuthorizationTokenTtlExceeded {
                now_ms,
                expires_at_ms: token.expires_at_ms,
                max_ttl_ms: self.nonce_ttl_ms,
            });
        }

        let sig = Signature::from_bytes(&token.signature);
        let msg = token.signing_message();
        if self.governance_verifying_key.verify(&msg, &sig).is_err() {
            return self.reject(BridgeRejectReason::InvalidAuthorizationToken);
        }

        if let Err(reason) = self.nonce_cache.check_admissible(token.nonce, now_ms) {
            return self.reject(reason);
        }

        let mut mcu_req = [JointActuationCommand::default(); DOF_COUNT];
        for (idx, cmd) in command.commands.iter().enumerate() {
            mcu_req[idx] = JointActuationCommand {
                joint_index: idx as u8,
                torque_nm: f64::from(cmd.target_torque_nm),
                velocity_radps: f64::from(cmd.target_velocity_rad_s),
                position_rad: f64::from(cmd.target_position_rad),
            };
        }

        let mut clamped = [ClampedJointCommand::default(); DOF_COUNT];
        let clamped_joints_count = match self.safety_plane.clamp_all_joints(
            &mcu_req,
            command.elapsed_since_heartbeat_ms,
            &mut clamped,
        ) {
            Ok(count) => count,
            Err(SafetyRejection::HardwareEStopActive) => {
                return self.reject(BridgeRejectReason::HardwareEStopActive);
            }
            Err(SafetyRejection::NonFiniteCommand) => {
                return self.reject(BridgeRejectReason::NonFiniteCommand { joint_index: 0 });
            }
            Err(_) => {
                return self.reject(BridgeRejectReason::SafetyPlaneDeEnergized);
            }
        };

        let stage = self.safety_plane.core().stage();
        if stage == WatchdogStage::DeEnergized {
            return self.reject(BridgeRejectReason::SafetyPlaneDeEnergized);
        }

        if let Err(reason) = self.nonce_cache.insert(token.nonce, token.expires_at_ms) {
            return self.reject(reason);
        }
        self.accepted_commands_count = self.accepted_commands_count.saturating_add(1);

        Ok(AuthorizedCommand {
            source_topic: command.source_topic.clone(),
            sequence: command.sequence,
            intent_digest: expected_digest,
            token_nonce: token.nonce,
            watchdog_stage: stage,
            clamped_joints_count,
            clamped_commands: clamped,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actuators::{ActuatorMap, JointFeedback, JointId};
    use crate::cia402::{Cia402State, OperationMode};
    use crate::mcap_ros2::ProprioceptiveImuSnapshot;
    use crate::ring::{reconcile_ring_cycle, TransportMode, EXPECTED_RING_WKC};
    use crate::safety_mcu::safety_limits_from_actuator_map;
    use crate::telemetry::{encode_transport_kind, RtTelemetryState, TelemetrySeqlock};
    use ed25519_dalek::SigningKey;

    fn nominal_commands() -> Vec<JointCommand> {
        vec![
            JointCommand {
                target_position_rad: 0.1,
                target_velocity_rad_s: 0.5,
                target_torque_nm: 10.0,
                mode: OperationMode::CyclicSynchronousTorque,
            };
            DOF_COUNT
        ]
    }

    fn sign_command(
        signing_key: &SigningKey,
        source_topic: &str,
        sequence: u64,
        timestamp_ns: u64,
        nonce: u64,
        expires_at_ms: u64,
        commands: Vec<JointCommand>,
    ) -> IncomingRos2Command {
        let digest =
            compute_ros2_command_intent_digest(source_topic, sequence, timestamp_ns, &commands);
        let token = ProceedToken::sign(
            signing_key,
            digest,
            [0x42; 32],
            nonce,
            timestamp_ns / 1_000_000,
            expires_at_ms,
        );
        IncomingRos2Command {
            source_topic: source_topic.to_string(),
            sequence,
            timestamp_ns,
            elapsed_since_heartbeat_ms: 2,
            proceed_token: Some(token),
            commands,
        }
    }

    #[test]
    fn ros2_bridge_rejects_unauthorized_or_stale_command_fail_closed() {
        let gov_key = SigningKey::from_bytes(&[0xA1; 32]);
        let rogue_key = SigningKey::from_bytes(&[0xB2; 32]);
        let map = ActuatorMap::humanoid_33dof();
        let safety_plane = SafetyPlane33Dof::new(safety_limits_from_actuator_map(&map));
        let mut bridge = FailClosedRos2Bridge::new(gov_key.verifying_key(), safety_plane);

        let now_ns: u64 = 5_000_000_000; // 5000 ms
        let fresh_ts_ns = now_ns - 2_000_000; // 2 ms atrás (<= 10 ms)
        let topic = "/joint_trajectory_controller/commands";

        // 1. Comando sem ProceedToken -> rejeitado fail-closed.
        let unsigned = IncomingRos2Command {
            source_topic: topic.to_string(),
            sequence: 1,
            timestamp_ns: fresh_ts_ns,
            elapsed_since_heartbeat_ms: 2,
            proceed_token: None,
            commands: nominal_commands(),
        };
        assert_eq!(
            bridge.ingest_external_command(&unsigned, now_ns),
            Err(BridgeRejectReason::MissingAuthorizationToken)
        );

        // 2. Comando com timestamp stale (> 10 ms) mesmo com token válido -> rejeitado fail-closed.
        let stale_ts_ns = now_ns - MAX_ROS2_COMMAND_AGE_NS - 1;
        let stale_cmd = sign_command(
            &gov_key,
            topic,
            2,
            stale_ts_ns,
            10,
            6_000,
            nominal_commands(),
        );
        assert!(matches!(
            bridge.ingest_external_command(&stale_cmd, now_ns),
            Err(BridgeRejectReason::StaleTimestamp { .. })
        ));

        // 3. Comando com NaN em uma junta -> rejeitado fail-closed.
        let mut nan_cmds = nominal_commands();
        nan_cmds[7].target_torque_nm = f32::NAN;
        let nan_cmd = sign_command(&gov_key, topic, 3, fresh_ts_ns, 11, 6_000, nan_cmds);
        assert_eq!(
            bridge.ingest_external_command(&nan_cmd, now_ns),
            Err(BridgeRejectReason::NonFiniteCommand { joint_index: 7 })
        );

        // 4. Token assinado por chave não autorizada -> rejeitado fail-closed.
        let rogue_cmd = sign_command(
            &rogue_key,
            topic,
            4,
            fresh_ts_ns,
            12,
            6_000,
            nominal_commands(),
        );
        assert_eq!(
            bridge.ingest_external_command(&rogue_cmd, now_ns),
            Err(BridgeRejectReason::InvalidAuthorizationToken)
        );

        // 5. Adulteração do payload após assinatura do token -> rejeitado por IntentDigestMismatch.
        let mut tampered_cmd = sign_command(
            &gov_key,
            topic,
            5,
            fresh_ts_ns,
            13,
            6_000,
            nominal_commands(),
        );
        tampered_cmd.commands[0].target_torque_nm = 55.0;
        assert_eq!(
            bridge.ingest_external_command(&tampered_cmd, now_ns),
            Err(BridgeRejectReason::IntentDigestMismatch)
        );

        // 6. Comando válido, fresco e autorizado passa pelos clamps pré-PWM do SafetyPlane33Dof.
        let mut over_torque_cmds = nominal_commands();
        over_torque_cmds[0].target_torque_nm = 500.0; // excede limite da junta 0 -> clampado
        let valid_cmd = sign_command(&gov_key, topic, 6, fresh_ts_ns, 14, 6_000, over_torque_cmds);
        let authorized = bridge
            .ingest_external_command(&valid_cmd, now_ns)
            .expect("comando autorizado e fresco deve ser admitido");
        assert_eq!(authorized.token_nonce, 14);
        assert_eq!(authorized.watchdog_stage, WatchdogStage::Nominal);
        assert_eq!(authorized.clamped_joints_count, 1);
        assert!(authorized.clamped_commands[0].was_clamped);
        assert!(authorized.clamped_commands[0].torque_nm <= 120.0);

        // 7. Replay do mesmo nonce -> rejeitado fail-closed.
        assert_eq!(
            bridge.ingest_external_command(&valid_cmd, now_ns),
            Err(BridgeRejectReason::ReplayedAuthorizationNonce { nonce: 14 })
        );

        // 8. E-stop físico ativo no SafetyPlane33Dof sobrepõe qualquer token válido.
        bridge.safety_plane_mut().core_mut().trip_hardware_estop();
        let estop_cmd = sign_command(
            &gov_key,
            topic,
            7,
            fresh_ts_ns,
            15,
            6_000,
            nominal_commands(),
        );
        assert_eq!(
            bridge.ingest_external_command(&estop_cmd, now_ns),
            Err(BridgeRejectReason::HardwareEStopActive)
        );

        assert_eq!(bridge.accepted_commands_count(), 1);
        assert_eq!(bridge.rejected_commands_count(), 7);
    }

    #[test]
    fn ros2_bridge_publishes_read_only_telemetry_topics() {
        let gov_key = SigningKey::from_bytes(&[0xC3; 32]);
        let map = ActuatorMap::humanoid_33dof();
        let safety_plane = SafetyPlane33Dof::new(safety_limits_from_actuator_map(&map));
        let mut bridge = FailClosedRos2Bridge::new(gov_key.verifying_key(), safety_plane.clone());

        let (kind_bytes, kind_len) = encode_transport_kind("ethercrab-dual-group");
        let ring = reconcile_ring_cycle(
            7,
            EXPECTED_RING_WKC,
            EXPECTED_RING_WKC,
            DOF_COUNT,
            DOF_COUNT,
            900,
        );
        let rt_state = RtTelemetryState {
            cycle_seq: 7,
            transport_mode: TransportMode::EtherCrabHardware,
            upper_dof_count: 18,
            lower_dof_count: 15,
            energized: true,
            barrier_permitted: true,
            transport_kind_bytes: kind_bytes,
            transport_kind_len: kind_len,
            hardware_connected: true,
            watchdog_stage: WatchdogStage::Nominal,
            ring,
            upper_ring: ring,
            lower_ring: ring,
            last_cycle_duration_ns: 35_000,
            max_jitter_ns: 5_000,
            joints: core::array::from_fn(|i| JointFeedback {
                joint: JointId::ALL[i],
                state: Cia402State::OperationEnabled,
                position_rad: 0.05,
                velocity_rad_s: 0.0,
                torque_nm: 1.0,
                temperature_c: 30.0,
                error_code: 0,
            }),
            fault_events_recorded: 0,
            pending_reconciliations: 0,
        };
        let seqlock = TelemetrySeqlock::new(rt_state);
        let imu = ProprioceptiveImuSnapshot {
            sequence: 7,
            imu_timestamp_ns: 2_000_000_000,
            accel_norm_mps2: 9.81,
            ..ProprioceptiveImuSnapshot::default()
        };
        let bundle = TelemetrySampleBundle::from_seqlock(
            &seqlock,
            Some(imu),
            &safety_plane,
            0,
            2_000_010_000,
        );

        let frames = bridge
            .publish_telemetry(&bundle)
            .expect("publicação read-only deve ter sucesso");
        let topics: Vec<&str> = frames.iter().map(|f| f.topic.as_str()).collect();
        assert_eq!(
            topics,
            vec!["/joint_states", "/imu", "/tf", "/arkhe/safety_state"]
        );
        assert_eq!(bridge.published_frames_count(), 4);
        assert_eq!(bridge.accepted_commands_count(), 0);
        assert_eq!(bridge.rejected_commands_count(), 0);
    }
}
