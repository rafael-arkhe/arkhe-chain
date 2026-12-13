//! Protocolo IPC fail-closed sobre socket Unix restrito (`IpcMediation::RestrictedUnixSocket`)
//! compartilhado entre o daemon RT `arkhe-ethercat-daemon` e a ponte cliente `arkhe-python-bridge`.

use crate::actuators::{JointCommand, JointId, DOF_COUNT};
use crate::barrier::SafeStopMode;
use crate::cia402::OperationMode;
use crate::master::BusTelemetrySnapshot;
use arkhe_barrier::{BarrierQualification, ChannelPolicyBinding};
use serde::{Deserialize, Serialize};

/// Caminho padrão do socket Unix restrito definido em `IpcMediation::RestrictedUnixSocket`.
pub const DEFAULT_SOCKET_PATH: &str = "/run/arkhe-broker/ethercat-bridge.sock";

/// Tamanho máximo de quadro JSON trocado por requisição/resposta IPC (256 KiB).
pub const MAX_IPC_FRAME_BYTES: usize = 262_144;

/// Payload de autorização enviado pelo chamador para verificação contra a chave pública
/// configurada no daemon (sem auto-assinatura em produção).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    pub effect_id: Vec<u8>,
    pub binding: ChannelPolicyBinding,
    pub qualification: BarrierQualification,
    pub observed_engine: [u8; 32],
    pub observed_binary: [u8; 32],
    pub now: i64,
}

/// Resumo serializável de uma preempção executada pela `arkhe-barrier`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreemptionSummary {
    pub status: String,
    pub requires_reconciliation: bool,
    pub all_drives_safe: bool,
    pub target_id: String,
    pub reason: String,
}

/// Requisições aceitas pelo servidor IPC do `arkhe-ethercat-daemon`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    /// Verifica `BarrierQualification` e `ChannelPolicyBinding` contra a chave verificadora
    /// configurada no daemon e solicita energização dos 33 drives.
    Authorize { payload: Box<AuthorizationRequest> },
    /// Publica comandos derivados de uma ação cognitiva na caixa postal RT e retorna
    /// o snapshot de telemetria após o ciclo PDO.
    StepAction { action: String },
    /// Renova o heartbeat do cliente sem alterar os alvos articulares.
    Heartbeat,
    /// Consulta o snapshot atual de telemetria de 33 DOF.
    GetSnapshot,
    /// Dispara preempção obrigatória via `arkhe-barrier` e parada segura nos 33 drives.
    TriggerPreemption {
        cause: String,
        #[serde(default)]
        mode: Option<SafeStopMode>,
    },
    /// Registra reconciliação explícita de operador após preempção.
    AcknowledgeReconciliation,
    /// Injeta ruptura física de cabo em um segmento do anel simulado (`dev-sim` apenas).
    #[cfg(feature = "dev-sim")]
    InjectCableBreak { segment: usize },
    /// Repara um segmento de cabo rompido no anel simulado (`dev-sim` apenas).
    #[cfg(feature = "dev-sim")]
    RepairCable { segment: usize },
}

/// Respostas retornadas pelo servidor IPC do `arkhe-ethercat-daemon`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Authorized {
        telemetry: Box<BusTelemetrySnapshot>,
    },
    Telemetry {
        telemetry: Box<BusTelemetrySnapshot>,
    },
    Preempted {
        summary: PreemptionSummary,
    },
    Reconciled,
    Ok,
    Error {
        code: String,
        message: String,
    },
}

/// Converte uma ação cognitiva de alto nível em um vetor de 33 comandos articulares.
pub fn commands_for_cognitive_action(action: &str) -> [JointCommand; DOF_COUNT] {
    let mut commands = [JointCommand::default(); DOF_COUNT];
    match action {
        "TRIGGER_AGRESSIVE_PURGE" | "EMERGENCY_SAFE_STOP" => {
            for cmd in &mut commands {
                cmd.target_position_rad = 0.0;
                cmd.target_torque_nm = 0.0;
                cmd.mode = OperationMode::CyclicSynchronousPosition;
            }
        }
        "SCALE_UP_RESOURCES" => {
            commands[JointId::TorsoPitch.index()].target_position_rad = 0.05;
            commands[JointId::LeftKneePitch.index()].target_position_rad = 0.25;
            commands[JointId::RightKneePitch.index()].target_position_rad = 0.25;
            commands[JointId::LeftHipPitch.index()].target_position_rad = -0.15;
            commands[JointId::RightHipPitch.index()].target_position_rad = -0.15;
        }
        "SHED_LIGHT_LOAD" => {
            commands[JointId::LeftShoulderPitch.index()].target_position_rad = 0.1;
            commands[JointId::RightShoulderPitch.index()].target_position_rad = 0.1;
            commands[JointId::LeftElbowPitch.index()].target_position_rad = -0.2;
            commands[JointId::RightElbowPitch.index()].target_position_rad = -0.2;
        }
        "OPTIMIZE_CONGESTION" | "MAINTAIN_STEADY_STATE" | "COLLECT_METRICS" => {
            commands[JointId::TorsoYaw.index()].target_position_rad = 0.02;
            commands[JointId::LeftAnklePitch.index()].target_position_rad = 0.04;
            commands[JointId::RightAnklePitch.index()].target_position_rad = 0.04;
        }
        _ => {}
    }
    commands
}

/// Constrói um `AuthorizationRequest` assinado para testes determinísticos de simulação.
///
/// Disponível **somente** quando a feature não-padrão `dev-sim` está habilitada.
#[cfg(feature = "dev-sim")]
pub fn dev_build_signed_authorization(
    socket_path: impl Into<std::path::PathBuf>,
    expected_peer_uid: u32,
    signing_key_bytes: [u8; 32],
    now: i64,
) -> (AuthorizationRequest, [u8; 32]) {
    use arkhe_barrier::container::{ContainerIsolationSpec, IpcMediation};
    use arkhe_barrier::{Channel, QUALIFICATION_VECTORS};
    use ed25519_dalek::SigningKey;
    use std::collections::BTreeMap;

    let signer = SigningKey::from_bytes(&signing_key_bytes);
    let pubkey = signer.verifying_key().to_bytes();
    let engine = [11u8; 32];
    let binary = [12u8; 32];
    let image = format!("sha256:{}", "c".repeat(64));

    let mut spec = ContainerIsolationSpec::hardened_default();
    spec.local_ipc = IpcMediation::RestrictedUnixSocket {
        socket_path: socket_path.into(),
        expected_peer_uid,
    };

    let vectors: BTreeMap<String, String> = QUALIFICATION_VECTORS
        .iter()
        .map(|v| ((*v).to_string(), "PASS".to_string()))
        .collect();

    let mut qual = BarrierQualification {
        version: 1,
        image: image.clone(),
        runtime_profile: spec.profile_digest(),
        engine_identity: engine,
        executor_digest: binary,
        issued_at: now.saturating_sub(60),
        expires_at: now.saturating_add(3_600),
        evidence_digest: [13u8; 32],
        vectors,
        signature: String::new(),
    };
    qual.sign(&signer);

    let binding = ChannelPolicyBinding {
        policy_digest: [14u8; 32],
        image,
        allowed_channels: vec![Channel::LocalIpc],
        isolation: spec,
    };

    let req = AuthorizationRequest {
        effect_id: b"arkhe-ethercat-daemon-ipc-v1".to_vec(),
        binding,
        qualification: qual,
        observed_engine: engine,
        observed_binary: binary,
        now,
    };

    (req, pubkey)
}
