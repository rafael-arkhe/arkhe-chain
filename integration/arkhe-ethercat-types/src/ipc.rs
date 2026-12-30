//! Protocolo IPC fail-closed sobre socket Unix restrito (`IpcMediation::RestrictedUnixSocket`)
//! compartilhado entre o daemon RT `arkhe-ethercat-daemon` e a ponte cliente `arkhe-python-bridge`.

use crate::actuators::{JointCommand, DOF_COUNT};
use crate::barrier::SafeStopMode;
use crate::ring::RingDomain;
use crate::telemetry::BusTelemetrySnapshot;
use arkhe_barrier::{BarrierQualification, ChannelPolicyBinding};
use arkhe_safety_mcu::{CanFdCommandKind, CanFdIntentFrame, ProceedToken};
use arkhe_safety_protocol::{decode_json_line, ProtocolError};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

/// Caminho padrão do socket Unix restrito definido em `IpcMediation::RestrictedUnixSocket`.
pub const DEFAULT_SOCKET_PATH: &str = "/run/arkhe-broker/ethercat-bridge.sock";

/// Tamanho máximo de quadro JSON trocado por requisição/resposta IPC (256 KiB).
pub const MAX_IPC_FRAME_BYTES: usize = 262_144;

/// Código de erro IPC canônico retornado fail-closed quando uma variante de injeção de falha
/// (`sim-test-only`) é recebida por um daemon compilado em modo de produção.
pub const IPC_ERR_FAULT_INJECTION_DISABLED: &str = "fault_injection_disabled";

/// Decodifica um quadro JSON do protocolo IPC EtherCAT em modo estrito (AACA/F0.1),
/// aplicando o limite [`MAX_IPC_FRAME_BYTES`] e rejeitando fail-closed quadros vazios,
/// chaves JSON duplicadas em qualquer nível de aninhamento e campos desconhecidos via
/// [`arkhe_safety_protocol::decode_json_line`].
pub fn decode_ethercat_ipc_json<T: DeserializeOwned>(raw: &str) -> Result<T, ProtocolError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ProtocolError::EmptyFrame);
    }
    if trimmed.len() > MAX_IPC_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge {
            actual: trimmed.len(),
            max: MAX_IPC_FRAME_BYTES,
        });
    }
    decode_json_line(trimmed)
}

/// Payload de autorização enviado pelo chamador para verificação contra a chave pública
/// configurada no daemon (sem auto-assinatura em produção).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct PreemptionSummary {
    pub status: String,
    pub requires_reconciliation: bool,
    pub all_drives_safe: bool,
    pub target_id: String,
    pub reason: String,
}

/// Requisições aceitas pelo servidor IPC do `arkhe-ethercat-daemon`.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
#[non_exhaustive]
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
    /// Injeta ruptura física de cabo em um segmento de um domínio do anel simulado (`sim-test-only` apenas no wire/daemon).
    InjectCableBreak {
        #[serde(default)]
        domain: Option<RingDomain>,
        segment: usize,
    },
    /// Repara um segmento de cabo rompido em um domínio do anel simulado (`sim-test-only` apenas no wire/daemon).
    RepairCable {
        #[serde(default)]
        domain: Option<RingDomain>,
        segment: usize,
    },
}

/// Representação wire estrita de [`IpcRequest`] com `deny_unknown_fields`.
///
/// Usa variantes struct vazias para `Heartbeat {}`, `GetSnapshot {}` e
/// `AcknowledgeReconciliation {}` para contornar a limitação do `serde` em
/// variantes unitárias de enums com tag interna (`#[serde(tag = "op")]`),
/// preservando a API pública de [`IpcRequest`].
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum IpcRequestWire {
    Authorize {
        payload: Box<AuthorizationRequest>,
    },
    StepAction {
        request: Box<AuthorizedStepRequest>,
    },
    Heartbeat {},
    GetSnapshot {},
    TriggerPreemption {
        cause: String,
        #[serde(default)]
        mode: Option<SafeStopMode>,
    },
    AcknowledgeReconciliation {},
    #[cfg(feature = "sim-test-only")]
    InjectCableBreak {
        #[serde(default)]
        domain: Option<RingDomain>,
        segment: usize,
    },
    #[cfg(feature = "sim-test-only")]
    RepairCable {
        #[serde(default)]
        domain: Option<RingDomain>,
        segment: usize,
    },
}

impl From<IpcRequestWire> for IpcRequest {
    fn from(wire: IpcRequestWire) -> Self {
        match wire {
            IpcRequestWire::Authorize { payload } => Self::Authorize { payload },
            IpcRequestWire::StepAction { request } => Self::StepAction { request },
            IpcRequestWire::Heartbeat {} => Self::Heartbeat,
            IpcRequestWire::GetSnapshot {} => Self::GetSnapshot,
            IpcRequestWire::TriggerPreemption { cause, mode } => {
                Self::TriggerPreemption { cause, mode }
            }
            IpcRequestWire::AcknowledgeReconciliation {} => Self::AcknowledgeReconciliation,
            #[cfg(feature = "sim-test-only")]
            IpcRequestWire::InjectCableBreak { domain, segment } => {
                Self::InjectCableBreak { domain, segment }
            }
            #[cfg(feature = "sim-test-only")]
            IpcRequestWire::RepairCable { domain, segment } => {
                Self::RepairCable { domain, segment }
            }
        }
    }
}

impl<'de> Deserialize<'de> for IpcRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        IpcRequestWire::deserialize(deserializer).map(Self::from)
    }
}

/// Respostas retornadas pelo servidor IPC do `arkhe-ethercat-daemon`.
#[derive(Debug, Clone, Serialize)]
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

/// Representação wire estrita de [`IpcResponse`] com `deny_unknown_fields`,
/// cobrindo inclusive variantes unitárias (`Reconciled {}` e `Ok {}`).
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum IpcResponseWire {
    Authorized {
        telemetry: Box<BusTelemetrySnapshot>,
    },
    Telemetry {
        telemetry: Box<BusTelemetrySnapshot>,
    },
    Preempted {
        summary: PreemptionSummary,
    },
    Reconciled {},
    Ok {},
    Error {
        code: String,
        message: String,
    },
}

impl From<IpcResponseWire> for IpcResponse {
    fn from(wire: IpcResponseWire) -> Self {
        match wire {
            IpcResponseWire::Authorized { telemetry } => Self::Authorized { telemetry },
            IpcResponseWire::Telemetry { telemetry } => Self::Telemetry { telemetry },
            IpcResponseWire::Preempted { summary } => Self::Preempted { summary },
            IpcResponseWire::Reconciled {} => Self::Reconciled,
            IpcResponseWire::Ok {} => Self::Ok,
            IpcResponseWire::Error { code, message } => Self::Error { code, message },
        }
    }
}

impl<'de> Deserialize<'de> for IpcResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        IpcResponseWire::deserialize(deserializer).map(Self::from)
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_ethercat_ipc_json_rejects_unknown_fields_and_duplicate_keys() {
        // Controle positivo
        assert!(matches!(
            decode_ethercat_ipc_json::<IpcRequest>(r#"{"op":"get_snapshot"}"#),
            Ok(IpcRequest::GetSnapshot)
        ));
        assert!(matches!(
            decode_ethercat_ipc_json::<IpcResponse>(r#"{"status":"ok"}"#),
            Ok(IpcResponse::Ok)
        ));

        // Campos desconhecidos em IpcRequest e IpcResponse (inclusive variantes unitárias)
        assert!(
            decode_ethercat_ipc_json::<IpcRequest>(r#"{"op":"get_snapshot","extra":1}"#).is_err()
        );
        assert!(
            decode_ethercat_ipc_json::<IpcRequest>(r#"{"op":"heartbeat","extra":true}"#).is_err()
        );
        assert!(decode_ethercat_ipc_json::<IpcResponse>(r#"{"status":"ok","extra":1}"#).is_err());
        assert!(decode_ethercat_ipc_json::<IpcResponse>(
            r#"{"status":"error","code":"x","message":"y","extra":1}"#
        )
        .is_err());

        // Chaves JSON duplicadas
        assert!(matches!(
            decode_ethercat_ipc_json::<IpcRequest>(r#"{"op":"heartbeat","op":"get_snapshot"}"#),
            Err(ProtocolError::DuplicateJsonKey(ref k)) if k == "op"
        ));
        assert!(matches!(
            decode_ethercat_ipc_json::<IpcResponse>(r#"{"status":"ok","status":"reconciled"}"#),
            Err(ProtocolError::DuplicateJsonKey(ref k)) if k == "status"
        ));

        // Campos desconhecidos e chaves duplicadas em PreemptionSummary e JointCommand
        assert!(decode_ethercat_ipc_json::<PreemptionSummary>(
            r#"{"status":"ok","requires_reconciliation":false,"all_drives_safe":true,"target_id":"t","reason":"r","extra":1}"#
        )
        .is_err());
        assert!(decode_ethercat_ipc_json::<JointCommand>(
            r#"{"target_position_rad":0.0,"target_velocity_rad_s":0.0,"target_torque_nm":0.0,"mode":"CyclicSynchronousPosition","extra":1}"#
        )
        .is_err());
        assert!(matches!(
            decode_ethercat_ipc_json::<JointCommand>(
                r#"{"target_position_rad":0.0,"target_position_rad":1.0,"target_velocity_rad_s":0.0,"target_torque_nm":0.0,"mode":"CyclicSynchronousPosition"}"#
            ),
            Err(ProtocolError::DuplicateJsonKey(ref k)) if k == "target_position_rad"
        ));

        // Operações de simulação devem ser rejeitadas no wire sem `sim-test-only` e aceitas com `sim-test-only`
        let break_json = r#"{"op":"inject_cable_break","segment":1}"#;
        let repair_json = r#"{"op":"repair_cable","segment":1}"#;
        #[cfg(not(feature = "sim-test-only"))]
        {
            assert!(
                decode_ethercat_ipc_json::<IpcRequest>(break_json).is_err(),
                "inject_cable_break deve ser rejeitado no wire sem sim-test-only"
            );
            assert!(
                decode_ethercat_ipc_json::<IpcRequest>(repair_json).is_err(),
                "repair_cable deve ser rejeitado no wire sem sim-test-only"
            );
        }
        #[cfg(feature = "sim-test-only")]
        {
            assert!(matches!(
                decode_ethercat_ipc_json::<IpcRequest>(break_json),
                Ok(IpcRequest::InjectCableBreak {
                    domain: None,
                    segment: 1
                })
            ));
            assert!(matches!(
                decode_ethercat_ipc_json::<IpcRequest>(repair_json),
                Ok(IpcRequest::RepairCable {
                    domain: None,
                    segment: 1
                })
            ));
        }
    }
}
