//! Cliente IPC fail-closed entre o runtime cognitivo Python (`embodiment.py`)
//! e o daemon RT dedicado `arkhe-ethercat-daemon`.
//!
//! O código Python nunca abre sockets brutos de rede (`AF_PACKET` / `SOCK_RAW`)
//! nem requer `CAP_NET_RAW` ou `CAP_SYS_NICE`. Toda comunicação ocorre sobre o
//! socket Unix restrito (`IpcMediation::RestrictedUnixSocket`) gerenciado pelo
//! daemon Rust, com verificação externa de `BarrierQualification` e `ChannelPolicyBinding`.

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

/// Sessão cliente IPC conectada ao `arkhe-ethercat-daemon` via socket Unix restrito.
pub struct EtherCatBridgeSession {
    writer: UnixStream,
    reader: BufReader<UnixStream>,
}

impl EtherCatBridgeSession {
    /// Conecta ao socket Unix restrito servido pelo `arkhe-ethercat-daemon`.
    pub fn connect(socket_path: &Path) -> Result<Self, String> {
        let stream = UnixStream::connect(socket_path).map_err(|err| {
            format!(
                "falha ao conectar ao daemon EtherCAT em '{}': {err}",
                socket_path.display()
            )
        })?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
        let reader_stream = stream
            .try_clone()
            .map_err(|err| format!("falha ao duplicar descritor IPC: {err}"))?;
        Ok(Self {
            writer: stream,
            reader: BufReader::new(reader_stream),
        })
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

        let mut line = String::new();
        let n = self
            .reader
            .read_line(&mut line)
            .map_err(|err| format!("erro ao ler resposta IPC: {err}"))?;
        if n == 0 {
            return Err("daemon EtherCAT encerrou a conexão IPC".into());
        }
        if n > MAX_IPC_FRAME_BYTES {
            return Err("resposta IPC excede limite máximo".into());
        }
        serde_json::from_str::<IpcResponse>(line.trim())
            .map_err(|err| format!("resposta IPC malformada: {err}"))
    }

    /// Envia `BarrierQualification` e `ChannelPolicyBinding` fornecidos pelo chamador
    /// para verificação contra a chave pública configurada no daemon.
    pub fn authorize(
        &mut self,
        payload: AuthorizationRequest,
    ) -> Result<BusTelemetrySnapshot, String> {
        match self.exchange(&IpcRequest::Authorize {
            payload: Box::new(payload),
        })? {
            IpcResponse::Authorized { telemetry } => Ok(*telemetry),
            IpcResponse::Error { code, message } => Err(format!("{code}: {message}")),
            other => Err(format!("resposta inesperada para Authorize: {other:?}")),
        }
    }

    /// Envia uma ação cognitiva ao daemon RT e retorna o snapshot de 33 DOF pós-ciclo.
    pub fn step_cognitive_action(&mut self, action: &str) -> Result<BusTelemetrySnapshot, String> {
        match self.exchange(&IpcRequest::StepAction {
            action: action.to_string(),
        })? {
            IpcResponse::Telemetry { telemetry } => Ok(*telemetry),
            IpcResponse::Error { code, message } => Err(format!("{code}: {message}")),
            other => Err(format!("resposta inesperada para StepAction: {other:?}")),
        }
    }

    /// Lê o snapshot atual de telemetria de 33 DOF do daemon.
    pub fn snapshot(&mut self) -> Result<BusTelemetrySnapshot, String> {
        match self.exchange(&IpcRequest::GetSnapshot)? {
            IpcResponse::Telemetry { telemetry } => Ok(*telemetry),
            IpcResponse::Error { code, message } => Err(format!("{code}: {message}")),
            other => Err(format!("resposta inesperada para GetSnapshot: {other:?}")),
        }
    }

    /// Dispara preempção obrigatória da `arkhe-barrier` no daemon.
    pub fn trigger_preemption(&mut self, cause: &str) -> Result<PreemptionSummary, String> {
        match self.exchange(&IpcRequest::TriggerPreemption {
            cause: cause.to_string(),
            mode: Some(SafeStopMode::QuickStop),
        })? {
            IpcResponse::Preempted { summary } => Ok(summary),
            IpcResponse::Error { code, message } => Err(format!("{code}: {message}")),
            other => Err(format!(
                "resposta inesperada para TriggerPreemption: {other:?}"
            )),
        }
    }

    /// Envia reconciliação explícita de operador ao daemon após preempção.
    pub fn acknowledge_reconciliation(&mut self) -> Result<(), String> {
        match self.exchange(&IpcRequest::AcknowledgeReconciliation)? {
            IpcResponse::Reconciled => Ok(()),
            IpcResponse::Error { code, message } => Err(format!("{code}: {message}")),
            other => Err(format!(
                "resposta inesperada para AcknowledgeReconciliation: {other:?}"
            )),
        }
    }

    /// Injeta ruptura de cabo no daemon em modo simulação (`dev-sim` apenas).
    #[cfg(feature = "dev-sim")]
    pub fn inject_cable_break(&mut self, segment: usize) -> Result<(), String> {
        match self.exchange(&IpcRequest::InjectCableBreak { segment })? {
            IpcResponse::Ok => Ok(()),
            IpcResponse::Error { code, message } => Err(format!("{code}: {message}")),
            other => Err(format!(
                "resposta inesperada para InjectCableBreak: {other:?}"
            )),
        }
    }

    /// Repara cabo no daemon em modo simulação (`dev-sim` apenas).
    #[cfg(feature = "dev-sim")]
    pub fn repair_cable(&mut self, segment: usize) -> Result<(), String> {
        match self.exchange(&IpcRequest::RepairCable { segment })? {
            IpcResponse::Ok => Ok(()),
            IpcResponse::Error { code, message } => Err(format!("{code}: {message}")),
            other => Err(format!("resposta inesperada para RepairCable: {other:?}")),
        }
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

/// Conecta ao daemon RT `arkhe-ethercat-daemon` via socket Unix restrito.
/// Retorna ponteiro nulo (fail-closed) se o daemon estiver indisponível.
///
/// # Safety
/// Quando `socket_path_ptr` não for nulo, deve apontar para `socket_path_len` bytes UTF-8 válidos.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_connect(
    socket_path_ptr: *const u8,
    socket_path_len: usize,
) -> *mut EtherCatBridgeSession {
    let path_str = if socket_path_ptr.is_null() || socket_path_len == 0 {
        DEFAULT_SOCKET_PATH
    } else {
        let slice = unsafe { std::slice::from_raw_parts(socket_path_ptr, socket_path_len) };
        match std::str::from_utf8(slice) {
            Ok(s) if !s.trim().is_empty() => s.trim(),
            _ => return std::ptr::null_mut(),
        }
    };

    match EtherCatBridgeSession::connect(Path::new(path_str)) {
        Ok(session) => Box::into_raw(Box::new(session)),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Libera a memória e encerra o socket IPC de uma sessão criada por [`arkhe_ethercat_connect`].
///
/// # Safety
/// O ponteiro `ptr` deve ser nulo ou ter sido retornado por [`arkhe_ethercat_connect`]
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
pub unsafe extern "C" fn arkhe_ethercat_authorize_json(
    ptr: *mut EtherCatBridgeSession,
    payload_ptr: *const u8,
    payload_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> i32 {
    let Some(session) = (unsafe { ptr.as_mut() }) else {
        return -1;
    };
    if payload_ptr.is_null() || payload_len == 0 || payload_len > MAX_IPC_FRAME_BYTES {
        return -2;
    }
    let slice = unsafe { std::slice::from_raw_parts(payload_ptr, payload_len) };
    let Ok(payload) = serde_json::from_slice::<AuthorizationRequest>(slice) else {
        return -3;
    };
    match session.authorize(payload) {
        Ok(snapshot) => write_json_to_buffer(&snapshot, out_buf, out_cap),
        Err(_) => -4,
    }
}

/// Executa um passo cognitivo via daemon RT e escreve o snapshot JSON em `out_buf`.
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

/// Consulta o snapshot atual de telemetria de 33 DOF do daemon e escreve JSON em `out_buf`.
///
/// # Safety
/// `ptr` e `out_buf` devem ser ponteiros válidos.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_snapshot_json(
    ptr: *mut EtherCatBridgeSession,
    out_buf: *mut u8,
    out_cap: usize,
) -> i32 {
    let Some(session) = (unsafe { ptr.as_mut() }) else {
        return -1;
    };
    match session.snapshot() {
        Ok(snapshot) => write_json_to_buffer(&snapshot, out_buf, out_cap),
        Err(_) => -4,
    }
}

/// Dispara preempção da `arkhe-barrier` no daemon e escreve o resumo JSON em `out_buf`.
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
    match session.trigger_preemption("preempção solicitada pela ponte Python") {
        Ok(summary) => write_json_to_buffer(&summary, out_buf, out_cap),
        Err(_) => -4,
    }
}

/// Envia reconciliação explícita de operador ao daemon após preempção.
///
/// # Safety
/// `ptr` deve apontar para uma sessão válida.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_acknowledge_reconciliation(
    ptr: *mut EtherCatBridgeSession,
) -> i32 {
    let Some(session) = (unsafe { ptr.as_mut() }) else {
        return -1;
    };
    match session.acknowledge_reconciliation() {
        Ok(()) => 0,
        Err(_) => -4,
    }
}

/// Injeta quebra de cabo em um segmento do anel simulado (`0..=33`).
/// Compilado apenas quando a feature não-padrão `dev-sim` está habilitada.
///
/// # Safety
/// `ptr` deve apontar para uma sessão válida.
#[cfg(feature = "dev-sim")]
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_inject_cable_break(
    ptr: *mut EtherCatBridgeSession,
    segment: usize,
) -> i32 {
    let Some(session) = (unsafe { ptr.as_mut() }) else {
        return -1;
    };
    match session.inject_cable_break(segment) {
        Ok(()) => 0,
        Err(_) => -4,
    }
}

/// Repara um segmento de cabo no anel simulado (`0..=33`).
/// Compilado apenas quando a feature não-padrão `dev-sim` está habilitada.
///
/// # Safety
/// `ptr` deve apontar para uma sessão válida.
#[cfg(feature = "dev-sim")]
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_repair_cable(
    ptr: *mut EtherCatBridgeSession,
    segment: usize,
) -> i32 {
    let Some(session) = (unsafe { ptr.as_mut() }) else {
        return -1;
    };
    match session.repair_cable(segment) {
        Ok(()) => 0,
        Err(_) => -4,
    }
}

/// Helper exclusivo de testes (`dev-sim`) para assinar um `AuthorizationRequest` usando
/// uma chave de teste fornecida pelo chamador (nunca uma chave hardcoded).
///
/// # Safety
/// `socket_path_ptr`, `signing_key_ptr` (32 bytes) e `out_buf` devem ser válidos.
#[cfg(feature = "dev-sim")]
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_build_dev_auth_json(
    socket_path_ptr: *const u8,
    socket_path_len: usize,
    signing_key_ptr: *const u8,
    signing_key_len: usize,
    expected_peer_uid: u32,
    now: i64,
    out_buf: *mut u8,
    out_cap: usize,
) -> i32 {
    #[derive(Serialize)]
    struct DevAuthBundle {
        auth: AuthorizationRequest,
        verifying_key_hex: String,
    }

    if socket_path_ptr.is_null()
        || socket_path_len == 0
        || signing_key_ptr.is_null()
        || signing_key_len != 32
    {
        return -1;
    }
    let path_slice = unsafe { std::slice::from_raw_parts(socket_path_ptr, socket_path_len) };
    let Ok(path_str) = std::str::from_utf8(path_slice) else {
        return -1;
    };
    let key_slice = unsafe { std::slice::from_raw_parts(signing_key_ptr, signing_key_len) };
    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(key_slice);

    let (auth, pubkey) = arkhe_ethercat_bus::ipc::dev_build_signed_authorization(
        path_str,
        expected_peer_uid,
        key_bytes,
        now,
    );
    let bundle = DevAuthBundle {
        auth,
        verifying_key_hex: hex::encode(pubkey),
    };
    write_json_to_buffer(&bundle, out_buf, out_cap)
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

        #[cfg(feature = "dev-sim")]
        {
            session.inject_cable_break(18).unwrap();
            let degraded = session.step_cognitive_action("SHED_LIGHT_LOAD").unwrap();
            assert_eq!(degraded.ring.reconciled_wkc, EXPECTED_RING_WKC);
            assert!(degraded.ring.bidirectional_active);

            session.repair_cable(18).unwrap();
            let recovered = session
                .step_cognitive_action("MAINTAIN_STEADY_STATE")
                .unwrap();
            assert_eq!(recovered.ring.health, RingHealth::Healthy);
            assert!(!recovered.ring.bidirectional_active);
        }

        let preempt = session
            .trigger_preemption("teste de parada segura")
            .unwrap();
        assert_eq!(preempt.status, "PreemptedUncertain");
        assert!(preempt.requires_reconciliation);
        assert!(preempt.all_drives_safe);

        daemon.shutdown();
    }

    #[test]
    fn bridge_connect_fails_closed_when_daemon_socket_is_missing() {
        let missing = Path::new("/tmp/arkhe-nonexistent-ethercat-daemon.sock");
        assert!(EtherCatBridgeSession::connect(missing).is_err());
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
