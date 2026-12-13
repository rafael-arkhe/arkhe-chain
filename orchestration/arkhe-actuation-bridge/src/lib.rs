//! Ponte desacoplada entre o [`AuthorizedActionExecutor`] (`arkhe-kernel`) e o barramento
//! EtherCAT de 33 DOF (`arkhe-ethercat-bus`) sem introduzir ciclos de dependência no kernel.
//!
//! Responsabilidades:
//! - Mapear [`SafeActuatorCommand`] validados e limitados pelo `arkhe-safety-daemon` para
//!   [`JointId`] e [`JointCommand`] canônicos de 33 DOF.
//! - Publicar comandos aprovados via [`NonBlockingBusMailbox::try_publish_commands`] sem
//!   alocações no laço PDO de 1 kHz do [`EtherCatMaster`].
//! - Acionar [`EtherCatMaster::trigger_barrier_preemption`] sempre que o daemon de segurança
//!   reportar E-stop, corrupção de telemetria, escalonamento de watchdog, indisponibilidade IPC
//!   ou falha na publicação da caixa postal.

#![deny(unsafe_code)]

use arkhe_core::Digest32;
use arkhe_ethercat_bus::{
    EtherCatMaster, JointCommand, JointId, NonBlockingBusMailbox, OperationMode,
    RedundantRingTransport, SafeStopMode, DOF_COUNT,
};
use arkhe_kernel::authorized_action_executor::{
    ActuatorDispatcher, SafeActuatorCommand, SafetyPreemptionHook, SafetyPreemptionReason,
};
use ed25519_dalek::{Signer, SigningKey};
use std::sync::{Arc, Mutex};

/// Separação de domínio BLAKE3 canônica do `arkhe-safety-daemon` para assinatura de comando.
pub const SAFETY_ACTUATOR_CMD_DOMAIN: &[u8] = b"ARKHE:SAFETY:ACTUATOR_CMD:v1\0";

/// Mapeia o identificador textual do atuador para o [`JointId`] canônico de 33 DOF.
pub fn joint_id_from_name(name: &str) -> Option<JointId> {
    let trimmed = name.trim();
    JointId::ALL
        .iter()
        .copied()
        .find(|joint| joint.name() == trimmed)
}

/// Calcula o digest BLAKE3 canônico esperado pelo `arkhe-safety-daemon` e assina com Ed25519,
/// retornando a assinatura em hexadecimal (128 caracteres hex = 64 bytes).
pub fn sign_safety_actuator_command(
    signing_key: &SigningKey,
    joint_id: &str,
    torque_nm: f64,
    velocity_rad_s: f64,
    position_rad: f64,
    nonce: Digest32,
) -> String {
    let mut nonce_bytes = [0u8; 8];
    nonce_bytes.copy_from_slice(&nonce.0[..8]);
    let payload_nonce = u64::from_le_bytes(nonce_bytes);

    let mut hasher = blake3::Hasher::new();
    hasher.update(SAFETY_ACTUATOR_CMD_DOMAIN);
    hasher.update(joint_id.as_bytes());
    hasher.update(&[0u8]);
    hasher.update(&torque_nm.to_bits().to_le_bytes());
    hasher.update(&velocity_rad_s.to_bits().to_le_bytes());
    hasher.update(&position_rad.to_bits().to_le_bytes());
    hasher.update(&payload_nonce.to_le_bytes());
    let digest = *hasher.finalize().as_bytes();
    hex::encode(signing_key.sign(&digest).to_bytes())
}

/// Gatilho de preempção da barreira (`BarrierSupervisor`) para colocação dos 33 drives em estado seguro.
pub trait PreemptionTrigger: Send + Sync {
    fn trigger_preemption(&self, target_id: &str, mode: SafeStopMode, cause: &str);
}

/// Implementação de [`PreemptionTrigger`] vinculada a um [`EtherCatMaster`] compartilhado.
pub struct SharedMasterPreemption<T: RedundantRingTransport> {
    master: Arc<Mutex<EtherCatMaster<T>>>,
}

impl<T: RedundantRingTransport> Clone for SharedMasterPreemption<T> {
    fn clone(&self) -> Self {
        Self {
            master: Arc::clone(&self.master),
        }
    }
}

impl<T: RedundantRingTransport + Send + 'static> SharedMasterPreemption<T> {
    pub fn new(master: Arc<Mutex<EtherCatMaster<T>>>) -> Self {
        Self { master }
    }

    /// Retorna um [`SafetyPreemptionHook`] pronto para ser conectado ao `UnixSocketSafetyPlaneGuard`.
    pub fn safety_preemption_hook(&self) -> SafetyPreemptionHook {
        let trigger = self.clone();
        Arc::new(move |reason: SafetyPreemptionReason| match reason {
            SafetyPreemptionReason::SafetyDaemonEStop { state, detail } => {
                trigger.trigger_preemption(
                    "safety-daemon-estop",
                    SafeStopMode::SafeTorqueOff,
                    &format!("E-stop no safety daemon ({state:?}): {detail}"),
                );
            }
            SafetyPreemptionReason::TelemetryCorrupted(detail) => {
                trigger.trigger_preemption(
                    "safety-daemon-telemetry-corrupted",
                    SafeStopMode::QuickStop,
                    &format!("telemetria corrompida no safety daemon: {detail}"),
                );
            }
            SafetyPreemptionReason::WatchdogEscalation { level, detail } => {
                trigger.trigger_preemption(
                    "safety-daemon-watchdog-escalation",
                    SafeStopMode::QuickStop,
                    &format!("escalonamento do watchdog ({level}): {detail}"),
                );
            }
            SafetyPreemptionReason::IpcUnavailable(detail) => {
                trigger.trigger_preemption(
                    "safety-daemon-ipc-unavailable",
                    SafeStopMode::SafeTorqueOff,
                    &format!("IPC do safety daemon indisponível: {detail}"),
                );
            }
        })
    }
}

impl<T: RedundantRingTransport + Send> PreemptionTrigger for SharedMasterPreemption<T> {
    fn trigger_preemption(&self, target_id: &str, mode: SafeStopMode, cause: &str) {
        if let Ok(mut guard) = self.master.lock() {
            let _ = guard.trigger_barrier_preemption(target_id, mode, cause);
        }
    }
}

/// Gatilho de preempção sem efeito (útil exclusivamente em microbenchmarks locais de admissão).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopPreemptionTrigger;

impl PreemptionTrigger for NoopPreemptionTrigger {
    fn trigger_preemption(&self, _target_id: &str, _mode: SafeStopMode, _cause: &str) {}
}

/// Despachante de atuadores que traduz [`SafeActuatorCommand`] para o mapa de 33 DOF
/// e publica de forma não bloqueante na [`NonBlockingBusMailbox`] do [`EtherCatMaster`].
pub struct EtherCatMailboxDispatcher<P: PreemptionTrigger> {
    mailbox: NonBlockingBusMailbox,
    command_buffer: Mutex<[JointCommand; DOF_COUNT]>,
    operation_mode: OperationMode,
    preemption: P,
}

impl<P: PreemptionTrigger> EtherCatMailboxDispatcher<P> {
    /// Cria um despachante conectado à caixa postal do mestre EtherCAT e ao gatilho de preempção.
    pub fn new(
        mailbox: NonBlockingBusMailbox,
        operation_mode: OperationMode,
        preemption: P,
    ) -> Self {
        Self {
            mailbox,
            command_buffer: Mutex::new([JointCommand::default(); DOF_COUNT]),
            operation_mode,
            preemption,
        }
    }

    /// Retorna uma cópia do buffer atual de 33 comandos articulares.
    pub fn current_commands(&self) -> Result<[JointCommand; DOF_COUNT], String> {
        self.command_buffer
            .lock()
            .map(|guard| *guard)
            .map_err(|_| "lock do buffer de comandos articulares envenenado".to_owned())
    }
}

impl<P: PreemptionTrigger> ActuatorDispatcher for EtherCatMailboxDispatcher<P> {
    fn dispatch(&self, command: &SafeActuatorCommand) -> Result<Vec<u8>, String> {
        let Some(joint_id) = joint_id_from_name(&command.actuator_id) else {
            let reason = format!(
                "identificador de junta desconhecido para EtherCAT 33-DOF: {}",
                command.actuator_id
            );
            self.preemption.trigger_preemption(
                "unknown-joint-id",
                SafeStopMode::QuickStop,
                &reason,
            );
            return Err(reason);
        };

        if !command.applied_torque_nm.is_finite()
            || !command.applied_velocity_rad_s.is_finite()
            || !command.applied_position_rad.is_finite()
        {
            let reason = format!(
                "comando articular não finito rejeitado antes da caixa postal na junta {}",
                joint_id.name()
            );
            self.preemption.trigger_preemption(
                "non-finite-command",
                SafeStopMode::QuickStop,
                &reason,
            );
            return Err(reason);
        }

        let joint_cmd = JointCommand {
            target_position_rad: command.applied_position_rad as f32,
            target_velocity_rad_s: command.applied_velocity_rad_s as f32,
            target_torque_nm: command.applied_torque_nm as f32,
            mode: self.operation_mode,
        };

        let snapshot = {
            let mut guard = self.command_buffer.lock().map_err(|_| {
                let reason = "lock do buffer de comandos articulares envenenado".to_owned();
                self.preemption.trigger_preemption(
                    "command-buffer-poisoned",
                    SafeStopMode::SafeTorqueOff,
                    &reason,
                );
                reason
            })?;
            guard[joint_id.index()] = joint_cmd;
            *guard
        };

        if !self.mailbox.try_publish_commands(&snapshot) {
            let reason = format!(
                "falha ao publicar comando na NonBlockingBusMailbox para junta {}",
                joint_id.name()
            );
            self.preemption.trigger_preemption(
                "mailbox-publish-failed",
                SafeStopMode::QuickStop,
                &reason,
            );
            return Err(reason);
        }

        Ok(b"MAILBOX_PUBLISHED".to_vec())
    }
}
