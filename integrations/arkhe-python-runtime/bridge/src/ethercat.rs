//! Ponte sem bloqueio entre o mestre EtherCAT nativo em Rust (`arkhe-ethercat-bus`)
//! e o runtime cognitivo Python (`embodiment.py` / `orchestrator.py`).
//!
//! O código Python nunca acessa sockets brutos de rede; toda comunicação ocorre
//! por meio de buffers pré-alocados sem bloqueio (`NonBlockingBusMailbox`) e
//! serialização JSON de tamanho limitado pela ABI C.

#[cfg(feature = "dev-auth")]
use arkhe_barrier::container::{ContainerIsolationSpec, IpcMediation};
use arkhe_barrier::preempt::Preemption;
#[cfg(feature = "dev-auth")]
use arkhe_barrier::QUALIFICATION_VECTORS;
use arkhe_barrier::{BarrierQualification, Channel, ChannelPolicyBinding, HoldReason};
use arkhe_ethercat_bus::{
    BarrierError, BusTelemetrySnapshot, EtherCatMaster, InMemoryRedundantRing, JointCommand,
    JointId, MasterError, OperationMode, SafeStopMode, DOF_COUNT,
};
#[cfg(feature = "dev-auth")]
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
#[cfg(feature = "dev-auth")]
use std::collections::BTreeMap;
#[cfg(feature = "dev-auth")]
use std::path::PathBuf;

/// Requisição JSON de autorização mediada via `arkhe-barrier` com qualificação externa.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BarrierAuthorizationRequest {
    pub effect_id: String,
    pub channel: Channel,
    pub binding: ChannelPolicyBinding,
    pub qualification: BarrierQualification,
    pub qualification_key: [u8; 32],
    pub observed_engine: [u8; 32],
    pub observed_binary: [u8; 32],
    pub now: i64,
}

/// Resumo serializável de uma preempção executada pela `arkhe-barrier`.
#[derive(Debug, Clone, Serialize)]
pub struct PreemptionSummary {
    pub status: &'static str,
    pub requires_reconciliation: bool,
    pub all_drives_safe: bool,
    pub target_id: String,
    pub reason: String,
}

/// Sessão gerenciada do barramento EtherCAT de 33 DOF para o runtime Python.
pub struct EtherCatBridgeSession {
    master: EtherCatMaster<InMemoryRedundantRing>,
}

impl Default for EtherCatBridgeSession {
    fn default() -> Self {
        Self::new()
    }
}

impl EtherCatBridgeSession {
    /// Cria uma nova sessão em modo de simulação de anel em memória (fail-closed).
    pub fn new() -> Self {
        Self {
            master: EtherCatMaster::new(InMemoryRedundantRing::new()),
        }
    }

    /// Verifica um payload JSON externo contendo `BarrierQualification` e `ChannelPolicyBinding`,
    /// concede autorização mediada pela `arkhe-barrier` e leva todos os 33 drives a `OperationEnabled`.
    pub fn authorize_and_energize_json(&mut self, payload: &[u8]) -> Result<(), MasterError> {
        let req: BarrierAuthorizationRequest = serde_json::from_slice(payload).map_err(|_| {
            MasterError::Barrier(BarrierError::Held {
                reason: HoldReason::QualificationInvalid,
            })
        })?;
        self.master.authorize_with_barrier(
            req.effect_id.as_bytes(),
            req.channel,
            Some(&req.binding),
            Some(&req.qualification),
            &req.qualification_key,
            req.observed_engine,
            req.observed_binary,
            req.now,
        )?;
        self.master.request_energize()?;

        for _ in 0..4 {
            self.master.run_pdo_cycle()?;
        }
        Ok(())
    }

    /// Concede qualificação mediada de desenvolvimento via `arkhe-barrier` e leva
    /// todos os 33 drives ao estado `OperationEnabled` em ciclos CiA 402.
    ///
    /// Disponível exclusivamente quando compilado com a feature não padrão `dev-auth`.
    #[cfg(feature = "dev-auth")]
    pub fn authorize_and_energize_dev(&mut self) -> Result<(), MasterError> {
        let signer = SigningKey::from_bytes(&[31u8; 32]);
        let pubkey = signer.verifying_key().to_bytes();
        let engine = [11u8; 32];
        let binary = [12u8; 32];
        let image = format!("sha256:{}", "c".repeat(64));

        let mut spec = ContainerIsolationSpec::hardened_default();
        spec.local_ipc = IpcMediation::RestrictedUnixSocket {
            socket_path: PathBuf::from("/run/arkhe-broker/ethercat-bridge.sock"),
            expected_peer_uid: 10001,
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
            issued_at: 1_000,
            expires_at: 86_000,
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

        self.master.authorize_with_barrier(
            b"arkhe-python-ethercat-bridge-v1",
            Channel::LocalIpc,
            Some(&binding),
            Some(&qual),
            &pubkey,
            engine,
            binary,
            5_000,
        )?;
        self.master.request_energize()?;

        for _ in 0..4 {
            self.master.run_pdo_cycle()?;
        }
        Ok(())
    }

    /// Publica um perfil de comando de 33 DOF derivado de uma ação cognitiva na
    /// caixa postal sem bloqueio e executa um ciclo PDO determinístico.
    pub fn step_cognitive_action(
        &mut self,
        action: &str,
    ) -> Result<BusTelemetrySnapshot, MasterError> {
        let mut commands = [JointCommand::default(); DOF_COUNT];
        match action {
            "TRIGGER_AGRESSIVE_PURGE" | "EMERGENCY_SAFE_STOP" => {
                // Reduz esforço motor para postura de contenção de baixa energia
                for cmd in &mut commands {
                    cmd.target_position_rad = 0.0;
                    cmd.target_torque_nm = 0.0;
                    cmd.mode = OperationMode::CyclicSynchronousPosition;
                }
            }
            "SCALE_UP_RESOURCES" => {
                // Estabilização postural coordenada nos 18 DOF superiores e 15 inferiores
                commands[JointId::TorsoPitch.index()].target_position_rad = 0.05;
                commands[JointId::LeftKneePitch.index()].target_position_rad = 0.25;
                commands[JointId::RightKneePitch.index()].target_position_rad = 0.25;
                commands[JointId::LeftHipPitch.index()].target_position_rad = -0.15;
                commands[JointId::RightHipPitch.index()].target_position_rad = -0.15;
            }
            "SHED_LIGHT_LOAD" => {
                // Redução de carga em membros superiores mantendo equilíbrio da pelve/pernas
                commands[JointId::LeftShoulderPitch.index()].target_position_rad = 0.1;
                commands[JointId::RightShoulderPitch.index()].target_position_rad = 0.1;
                commands[JointId::LeftElbowPitch.index()].target_position_rad = -0.2;
                commands[JointId::RightElbowPitch.index()].target_position_rad = -0.2;
            }
            "OPTIMIZE_CONGESTION" | "MAINTAIN_STEADY_STATE" | "COLLECT_METRICS" => {
                // Postura nominal equilibrada com micro-ajuste de tronco e tornozelos
                commands[JointId::TorsoYaw.index()].target_position_rad = 0.02;
                commands[JointId::LeftAnklePitch.index()].target_position_rad = 0.04;
                commands[JointId::RightAnklePitch.index()].target_position_rad = 0.04;
            }
            _ => {}
        }

        let mailbox = self.master.mailbox();
        let _ = mailbox.try_publish_commands(&commands);
        self.master.run_pdo_cycle()?;
        Ok(self.master.telemetry_snapshot())
    }

    /// Injeta ruptura física de cabo em um segmento do anel simulado (`0..=33`).
    pub fn inject_cable_break(&mut self, segment: usize) {
        self.master.transport_mut().inject_cable_break(segment);
    }

    /// Repara um segmento de cabo rompido no anel simulado.
    pub fn repair_cable(&mut self, segment: usize) {
        self.master.transport_mut().repair_cable(segment);
    }

    /// Aciona preempção obrigatória da `arkhe-barrier` e retorna o resumo para reconciliação.
    pub fn trigger_preemption(&mut self, cause: &str) -> PreemptionSummary {
        let outcome = self.master.trigger_barrier_preemption(
            "python-runtime-preempt",
            SafeStopMode::QuickStop,
            cause,
        );
        let (status, target_id, reason) = match &outcome {
            Preemption::PreemptedUncertain { target_id, reason } => {
                ("PreemptedUncertain", target_id.clone(), reason.clone())
            }
            other => (
                "Other",
                "python-runtime-preempt".into(),
                format!("{other:?}"),
            ),
        };
        PreemptionSummary {
            status,
            requires_reconciliation: outcome.requires_reconciliation(),
            all_drives_safe: self.master.all_drives_safe(),
            target_id,
            reason,
        }
    }

    /// Retorna o snapshot atual de telemetria de 33 DOF.
    pub fn snapshot(&self) -> BusTelemetrySnapshot {
        self.master.telemetry_snapshot()
    }
}

fn write_json_to_buffer<T: Serialize>(value: &T, out_buf: *mut u8, out_cap: usize) -> i32 {
    if out_buf.is_null() || out_cap == 0 {
        return -1;
    }
    let Ok(bytes) = serde_json::to_vec(value) else {
        return -2;
    };
    if bytes.len() > out_cap {
        return -3;
    }
    // SAFETY: `out_buf` foi validado como não nulo e `bytes.len() <= out_cap`.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, bytes.len());
    }
    bytes.len() as i32
}

/// Cria uma sessão EtherCAT gerenciada para uso via `ctypes` no Python.
#[no_mangle]
pub extern "C" fn arkhe_ethercat_session_new() -> *mut EtherCatBridgeSession {
    Box::into_raw(Box::new(EtherCatBridgeSession::new()))
}

/// Libera a memória de uma sessão EtherCAT criada por [`arkhe_ethercat_session_new`].
///
/// # Safety
/// O ponteiro `ptr` deve ser nulo ou ter sido retornado por [`arkhe_ethercat_session_new`]
/// e ainda não liberado.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_session_free(ptr: *mut EtherCatBridgeSession) {
    if !ptr.is_null() {
        drop(unsafe { Box::from_raw(ptr) });
    }
}

/// Verifica uma qualificação externa da `arkhe-barrier` em JSON e energiza os 33 drives.
///
/// # Safety
/// `ptr` deve apontar para uma sessão válida criada por [`arkhe_ethercat_session_new`]
/// e `payload_ptr` deve apontar para um buffer válido de `payload_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_authorize_json(
    ptr: *mut EtherCatBridgeSession,
    payload_ptr: *const u8,
    payload_len: usize,
) -> i32 {
    let Some(session) = (unsafe { ptr.as_mut() }) else {
        return -1;
    };
    if payload_ptr.is_null() || payload_len == 0 {
        return -2;
    }
    let payload = unsafe { std::slice::from_raw_parts(payload_ptr, payload_len) };
    match session.authorize_and_energize_json(payload) {
        Ok(()) => 0,
        Err(_) => -3,
    }
}

/// Autoriza e energiza os 33 drives via `arkhe-barrier` em modo de desenvolvimento.
///
/// Disponível exclusivamente quando compilado com a feature não padrão `dev-auth`.
///
/// # Safety
/// `ptr` deve apontar para uma sessão válida criada por [`arkhe_ethercat_session_new`].
#[cfg(feature = "dev-auth")]
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_authorize_dev(ptr: *mut EtherCatBridgeSession) -> i32 {
    let Some(session) = (unsafe { ptr.as_mut() }) else {
        return -1;
    };
    match session.authorize_and_energize_dev() {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// Executa um passo cognitivo no barramento de 33 DOF e escreve o snapshot JSON em `out_buf`.
///
/// # Safety
/// `ptr`, `action_ptr` e `out_buf` devem ser válidos pelos respectivos tamanhos.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_step_action_json(
    ptr: *mut EtherCatBridgeSession,
    action_ptr: *const u8,
    action_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> i32 {
    let Some(session) = (unsafe { ptr.as_mut() }) else {
        return -1;
    };
    let action = if action_ptr.is_null() || action_len == 0 {
        ""
    } else {
        let slice = unsafe { std::slice::from_raw_parts(action_ptr, action_len) };
        std::str::from_utf8(slice).unwrap_or("")
    };
    match session.step_cognitive_action(action) {
        Ok(snapshot) => write_json_to_buffer(&snapshot, out_buf, out_cap),
        Err(_) => -4,
    }
}

/// Injeta quebra de cabo em um segmento do anel simulado (`0..=33`).
///
/// # Safety
/// `ptr` deve apontar para uma sessão válida.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_inject_cable_break(
    ptr: *mut EtherCatBridgeSession,
    segment: usize,
) -> i32 {
    let Some(session) = (unsafe { ptr.as_mut() }) else {
        return -1;
    };
    session.inject_cable_break(segment);
    0
}

/// Repara um segmento de cabo no anel simulado (`0..=33`).
///
/// # Safety
/// `ptr` deve apontar para uma sessão válida.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_repair_cable(
    ptr: *mut EtherCatBridgeSession,
    segment: usize,
) -> i32 {
    let Some(session) = (unsafe { ptr.as_mut() }) else {
        return -1;
    };
    session.repair_cable(segment);
    0
}

/// Dispara preempção da `arkhe-barrier` e escreve o resumo JSON em `out_buf`.
///
/// # Safety
/// `ptr` e `out_buf` devem ser ponteiros válidos.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_trigger_preempt_json(
    ptr: *mut EtherCatBridgeSession,
    out_buf: *mut u8,
    out_cap: usize,
) -> i32 {
    let Some(session) = (unsafe { ptr.as_mut() }) else {
        return -1;
    };
    let summary = session.trigger_preemption("preempção solicitada pela ponte Python");
    write_json_to_buffer(&summary, out_buf, out_cap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_barrier::container::{ContainerIsolationSpec, IpcMediation};
    use arkhe_barrier::QUALIFICATION_VECTORS;
    use arkhe_ethercat_bus::{RingHealth, EXPECTED_RING_WKC};
    use ed25519_dalek::SigningKey;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn build_signed_auth_request() -> BarrierAuthorizationRequest {
        let signer = SigningKey::from_bytes(&[42u8; 32]);
        let pubkey = signer.verifying_key().to_bytes();
        let engine = [11u8; 32];
        let binary = [12u8; 32];
        let image = format!("sha256:{}", "c".repeat(64));

        let mut spec = ContainerIsolationSpec::hardened_default();
        spec.local_ipc = IpcMediation::RestrictedUnixSocket {
            socket_path: PathBuf::from("/run/arkhe-broker/ethercat-bridge.sock"),
            expected_peer_uid: 10001,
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
            issued_at: 1_000,
            expires_at: 86_000,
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

        BarrierAuthorizationRequest {
            effect_id: "arkhe-python-ethercat-bridge-v1".to_string(),
            channel: Channel::LocalIpc,
            binding,
            qualification: qual,
            qualification_key: pubkey,
            observed_engine: engine,
            observed_binary: binary,
            now: 5_000,
        }
    }

    #[test]
    fn bridge_session_starts_fail_closed_and_labels_simulation_transport() {
        let session = EtherCatBridgeSession::new();
        let snap = session.snapshot();
        assert!(!snap.energized);
        assert!(!snap.barrier_permitted);
        assert_eq!(snap.transport_kind, "in-memory-simulation");
        assert!(!snap.hardware_connected);
    }

    #[test]
    fn bridge_session_executes_33dof_cycle_cable_fault_and_preemption_via_json_auth() {
        let mut session = EtherCatBridgeSession::new();
        let payload = serde_json::to_vec(&build_signed_auth_request()).unwrap();
        session.authorize_and_energize_json(&payload).unwrap();

        let snap = session.step_cognitive_action("SCALE_UP_RESOURCES").unwrap();
        assert_eq!(snap.upper_dof_count, 18);
        assert_eq!(snap.lower_dof_count, 15);
        assert_eq!(snap.joints.len(), 33);
        assert!(snap.energized);
        assert!(snap.barrier_permitted);
        assert_eq!(snap.transport_kind, "in-memory-simulation");
        assert!(!snap.hardware_connected);
        assert_eq!(snap.ring.reconciled_wkc, EXPECTED_RING_WKC);
        assert_eq!(snap.ring.health, RingHealth::Healthy);

        session.inject_cable_break(18);
        let degraded = session.step_cognitive_action("SHED_LIGHT_LOAD").unwrap();
        assert_eq!(degraded.ring.reconciled_wkc, EXPECTED_RING_WKC);
        assert!(degraded.ring.bidirectional_active);

        let preempt = session.trigger_preemption("teste de parada segura");
        assert_eq!(preempt.status, "PreemptedUncertain");
        assert!(preempt.requires_reconciliation);
        assert!(preempt.all_drives_safe);
    }

    #[test]
    fn bridge_session_rejects_tampered_and_invalid_authorization_json() {
        let mut session = EtherCatBridgeSession::new();
        assert!(session.authorize_and_energize_json(b"{}").is_err());

        let mut req = build_signed_auth_request();
        req.now = 99_999; // expirado
        let expired_payload = serde_json::to_vec(&req).unwrap();
        assert!(session
            .authorize_and_energize_json(&expired_payload)
            .is_err());

        let mut tampered = build_signed_auth_request();
        tampered.qualification.signature = "00".repeat(64);
        let tampered_payload = serde_json::to_vec(&tampered).unwrap();
        assert!(session
            .authorize_and_energize_json(&tampered_payload)
            .is_err());

        let snap = session.snapshot();
        assert!(!snap.energized);
        assert!(!snap.barrier_permitted);
    }

    #[cfg(feature = "dev-auth")]
    #[test]
    fn bridge_session_dev_auth_works_when_feature_enabled() {
        let mut session = EtherCatBridgeSession::new();
        session.authorize_and_energize_dev().unwrap();
        let snap = session.snapshot();
        assert!(snap.energized);
        assert!(snap.barrier_permitted);
    }
}
