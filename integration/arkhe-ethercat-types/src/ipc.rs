//! Protocolo IPC fail-closed sobre socket Unix restrito (`IpcMediation::RestrictedUnixSocket`)
//! compartilhado entre o daemon RT `arkhe-ethercat-daemon` e a ponte cliente `arkhe-python-bridge`.

use crate::actuators::{JointCommand, DOF_COUNT};
use crate::barrier::SafeStopMode;
#[cfg(feature = "sim-test-only")]
use crate::ring::RingDomain;
use crate::telemetry::BusTelemetrySnapshot;
use arkhe_barrier::{BarrierQualification, ChannelPolicyBinding};
use arkhe_safety_mcu::{CanFdCommandKind, CanFdIntentFrame, ProceedToken};
use serde::{Deserialize, Serialize};

/// Caminho padrão do socket Unix restrito definido em `IpcMediation::RestrictedUnixSocket`.
pub const DEFAULT_SOCKET_PATH: &str = "/run/arkhe-broker/ethercat-bridge.sock";

/// Tamanho máximo de quadro JSON trocado por requisição/resposta IPC (256 KiB).
pub const MAX_IPC_FRAME_BYTES: usize = 262_144;

/// Payload assinado de atuação enviado em `IpcRequest::StepAction`.
///
/// Toda atuação via IPC deve carregar um token Ed25519 emitido pelo
/// `AuthorizedActionExecutor` e passar obrigatoriamente pela ordem
/// `safety -> token -> execution` na `SafetyMcuEtherCatBridge`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedStepActionRequest {
    pub sequence: u64,
    pub intent_digest: [u8; 32],
    pub policy_digest: [u8; 32],
    pub nonce: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    /// Assinatura Ed25519 de 64 bytes codificada em hexadecimal (128 caracteres).
    pub signature_hex: String,
    /// Comandos articulares solicitados (exatamente `DOF_COUNT = 33` entradas).
    pub commands: Vec<JointCommand>,
}

impl SignedStepActionRequest {
    /// Constrói um payload assinado a partir de um [`ProceedToken`] e do vetor de 33 comandos.
    pub fn from_proceed_token(
        sequence: u64,
        token: &ProceedToken,
        commands: [JointCommand; DOF_COUNT],
    ) -> Self {
        Self {
            sequence,
            intent_digest: token.intent_digest,
            policy_digest: token.policy_digest,
            nonce: token.nonce,
            issued_at_ms: token.issued_at_ms,
            expires_at_ms: token.expires_at_ms,
            signature_hex: hex::encode(token.signature),
            commands: commands.to_vec(),
        }
    }

    /// Converte e valida estruturalmente o payload em `(CanFdIntentFrame, [JointCommand; DOF_COUNT])`.
    /// Falha em modo fail-closed se o tamanho de comandos ou da assinatura for inválido.
    pub fn into_mcu_frame_and_commands(
        &self,
    ) -> Result<(CanFdIntentFrame, [JointCommand; DOF_COUNT]), &'static str> {
        if self.commands.len() != DOF_COUNT {
            return Err("StepAction deve conter exatamente 33 comandos articulares");
        }
        let sig_bytes = hex::decode(self.signature_hex.trim())
            .map_err(|_| "assinatura Ed25519 hexadecimal inválida")?;
        if sig_bytes.len() != 64 {
            return Err("assinatura Ed25519 deve ter exatamente 64 bytes");
        }
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&sig_bytes);

        let token = ProceedToken {
            intent_digest: self.intent_digest,
            policy_digest: self.policy_digest,
            nonce: self.nonce,
            issued_at_ms: self.issued_at_ms,
            expires_at_ms: self.expires_at_ms,
            signature,
        };
        let frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Actuate33Dof,
            sequence: self.sequence,
            intent_digest: self.intent_digest,
            proceed_token: Some(token),
        };
        let mut arr = [JointCommand::default(); DOF_COUNT];
        arr.copy_from_slice(&self.commands);
        Ok((frame, arr))
    }
}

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

/// Requisição de atuação autorizada (`safety -> token -> execution`) contendo os 33 comandos
/// articulares e o token Ed25519 `ProceedToken` emitido pelo `AuthorizedActionExecutor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizedStepRequest {
    pub sequence: u64,
    pub intent_digest: [u8; 32],
    pub policy_digest: [u8; 32],
    pub nonce: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    /// Assinatura Ed25519 em hexadecimal (128 caracteres / 64 bytes).
    pub signature_hex: String,
    /// Exatamente `DOF_COUNT` (33) comandos articulares sujeitos aos clamps da `SafetyPlane`.
    pub commands: Vec<JointCommand>,
}

impl AuthorizedStepRequest {
    /// Constrói um `AuthorizedStepRequest` a partir de um `ProceedToken` assinado e dos 33 comandos.
    pub fn from_proceed_token(
        sequence: u64,
        token: ProceedToken,
        commands: [JointCommand; DOF_COUNT],
    ) -> Self {
        Self {
            sequence,
            intent_digest: token.intent_digest,
            policy_digest: token.policy_digest,
            nonce: token.nonce,
            issued_at_ms: token.issued_at_ms,
            expires_at_ms: token.expires_at_ms,
            signature_hex: hex::encode(token.signature),
            commands: commands.to_vec(),
        }
    }

    /// Converte para `(CanFdIntentFrame, [JointCommand; DOF_COUNT])` validando estrutura fail-closed.
    pub fn into_mcu_frame_and_commands(
        &self,
    ) -> Result<(CanFdIntentFrame, [JointCommand; DOF_COUNT]), String> {
        if self.commands.len() != DOF_COUNT {
            return Err(format!(
                "esperados exatamente {DOF_COUNT} comandos articulares, recebidos {}",
                self.commands.len()
            ));
        }
        let sig_bytes = hex::decode(self.signature_hex.trim())
            .map_err(|e| format!("assinatura Ed25519 hex inválida: {e}"))?;
        if sig_bytes.len() != 64 {
            return Err(format!(
                "assinatura Ed25519 deve ter 64 bytes (recebido {})",
                sig_bytes.len()
            ));
        }
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&sig_bytes);

        let token = ProceedToken {
            intent_digest: self.intent_digest,
            policy_digest: self.policy_digest,
            nonce: self.nonce,
            issued_at_ms: self.issued_at_ms,
            expires_at_ms: self.expires_at_ms,
            signature,
        };
        let frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Actuate33Dof,
            sequence: self.sequence,
            intent_digest: self.intent_digest,
            proceed_token: Some(token),
        };
        let mut arr = [JointCommand::default(); DOF_COUNT];
        arr.copy_from_slice(&self.commands);
        Ok((frame, arr))
    }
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
    /// Publica comandos articulares autorizados com token Ed25519 verificado via
    /// `SafetyMcuEtherCatBridge` (`safety -> token -> execution`).
    StepAction { request: Box<AuthorizedStepRequest> },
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
    /// Injeta ruptura física de cabo em um segmento de um domínio do anel simulado (`sim-test-only` apenas).
    #[cfg(feature = "sim-test-only")]
    InjectCableBreak {
        #[serde(default)]
        domain: Option<RingDomain>,
        segment: usize,
    },
    /// Repara um segmento de cabo rompido em um domínio do anel simulado (`sim-test-only` apenas).
    #[cfg(feature = "sim-test-only")]
    RepairCable {
        #[serde(default)]
        domain: Option<RingDomain>,
        segment: usize,
    },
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

/// Constrói um `AuthorizationRequest` assinado para testes determinísticos de simulação.
///
/// Disponível **somente** quando a feature não-padrão `sim-test-only` está habilitada.
#[cfg(feature = "sim-test-only")]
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
