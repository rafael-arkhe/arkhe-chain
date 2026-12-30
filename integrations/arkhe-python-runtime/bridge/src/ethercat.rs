//! Cliente IPC fail-closed entre o runtime cognitivo Python (`embodiment.py`)
//! e o daemon RT dedicado `arkhe-ethercat-daemon`.
//!
//! O código Python nunca abre sockets brutos de rede (`AF_PACKET` / `SOCK_RAW`)
//! nem requer `CAP_NET_RAW` ou `CAP_SYS_NICE`. Toda comunicação ocorre sobre o
//! socket Unix restrito (`IpcMediation::RestrictedUnixSocket`) gerenciado pelo
//! daemon Rust, com verificação externa de `BarrierQualification` e `ChannelPolicyBinding`.

use arkhe_ethercat_types::{
    decode_ethercat_ipc_json, AuthorizationRequest, AuthorizedStepRequest, BusTelemetrySnapshot,
    IpcRequest, IpcResponse, PreemptionSummary, SafeStopMode, DEFAULT_SOCKET_PATH,
    MAX_IPC_FRAME_BYTES,
};
use serde::Serialize;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// Lê uma linha IPC delimitada por `\n` aplicando limite rígido de bytes durante a leitura
/// (`Read::take(max_bytes + 1)`), evitando alocação ilimitada antes da validação do quadro.
fn read_bounded_ethercat_ipc_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<String, String> {
    let mut line = String::new();
    let limit = (max_bytes as u64).saturating_add(1);
    let n = reader
        .take(limit)
        .read_line(&mut line)
        .map_err(|err| format!("erro ao ler resposta IPC: {err}"))?;
    if n == 0 {
        return Err("daemon EtherCAT encerrou a conexão IPC".into());
    }
    if n > max_bytes {
        return Err("resposta IPC excede limite máximo".into());
    }
    if !line.ends_with('\n') {
        return Err("resposta IPC incompleta sem delimitador de linha".into());
    }
    Ok(line)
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
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .map_err(|err| format!("falha ao configurar timeout de leitura IPC: {err}"))?;
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .map_err(|err| format!("falha ao configurar timeout de escrita IPC: {err}"))?;
        let reader_stream = stream
            .try_clone()
            .map_err(|err| format!("falha ao duplicar descritor IPC: {err}"))?;
        Ok(Self {
            writer: stream,
            reader: BufReader::new(reader_stream),
        })
    }

    fn exchange(&mut self, request: &IpcRequest) -> Result<IpcResponse, String> {
        let mut bytes =
            serde_json::to_vec(request).map_err(|err| format!("erro ao serializar IPC: {err}"))?;
        if bytes.len() > MAX_IPC_FRAME_BYTES {
            return Err("payload IPC excede limite máximo".into());
        }
        bytes.push(b'\n');
        self.writer
            .write_all(&bytes)
            .map_err(|err| format!("erro ao enviar requisição IPC: {err}"))?;
        self.writer
            .flush()
            .map_err(|err| format!("erro ao descarregar requisição IPC: {err}"))?;

        let line = read_bounded_ethercat_ipc_line(&mut self.reader, MAX_IPC_FRAME_BYTES)?;
        decode_ethercat_ipc_json::<IpcResponse>(line.trim())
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

    /// Envia uma ação cognitiva autorizada (`AuthorizedStepRequest` em JSON com `ProceedToken`)
    /// ao daemon RT e retorna o snapshot de 33 DOF pós-ciclo.
    pub fn step_cognitive_action(&mut self, action: &str) -> Result<BusTelemetrySnapshot, String> {
        let request: AuthorizedStepRequest = decode_ethercat_ipc_json(action).map_err(|err| {
            format!("FAIL_CLOSED: AuthorizedStepRequest JSON inválido para StepAction: {err}")
        })?;
        match self.exchange(&IpcRequest::StepAction {
            request: Box::new(request),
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

    /// Injeta ruptura de cabo no daemon em modo simulação (`sim-test-only` apenas).
    #[cfg(feature = "sim-test-only")]
    pub fn inject_cable_break(&mut self, segment: usize) -> Result<(), String> {
        match self.exchange(&IpcRequest::InjectCableBreak {
            domain: None,
            segment,
        })? {
            IpcResponse::Ok => Ok(()),
            IpcResponse::Error { code, message } => Err(format!("{code}: {message}")),
            other => Err(format!(
                "resposta inesperada para InjectCableBreak: {other:?}"
            )),
        }
    }

    /// Repara cabo no daemon em modo simulação (`sim-test-only` apenas).
    #[cfg(feature = "sim-test-only")]
    pub fn repair_cable(&mut self, segment: usize) -> Result<(), String> {
        match self.exchange(&IpcRequest::RepairCable {
            domain: None,
            segment,
        })? {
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

/// Encaminha um payload JSON `AuthorizationRequest` (contendo `BarrierQualification` e
/// `ChannelPolicyBinding` assinados externamente) para verificação pelo daemon.
///
/// # Safety
/// `ptr` deve apontar para uma sessão válida criada por [`arkhe_ethercat_connect`].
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
    let Ok(payload_str) = std::str::from_utf8(slice) else {
        return -3;
    };
    let Ok(payload) = decode_ethercat_ipc_json::<AuthorizationRequest>(payload_str) else {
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
/// Compilado apenas quando a feature não-padrão `sim-test-only` está habilitada.
///
/// # Safety
/// `ptr` deve apontar para uma sessão válida.
#[cfg(feature = "sim-test-only")]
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
/// Compilado apenas quando a feature não-padrão `sim-test-only` está habilitada.
///
/// # Safety
/// `ptr` deve apontar para uma sessão válida.
#[cfg(feature = "sim-test-only")]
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

/// Helper exclusivo de testes (`sim-test-only`) para assinar um `AuthorizationRequest` usando
/// uma chave de teste fornecida pelo chamador (nunca uma chave hardcoded).
///
/// # Safety
/// `socket_path_ptr`, `signing_key_ptr` (32 bytes) e `out_buf` devem ser válidos.
#[cfg(feature = "sim-test-only")]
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

    let (auth, pubkey) = arkhe_ethercat_types::ipc::dev_build_signed_authorization(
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
    use arkhe_barrier::{
        BarrierQualification, Channel, ChannelPolicyBinding, QUALIFICATION_VECTORS,
    };
    use arkhe_ethercat_types::{
        ActuatorGroup, GroupRingCycleReport, RingCycleReport, RingHealth, TransportMode, DOF_COUNT,
        EXPECTED_RING_WKC, LOWER_DOF_COUNT, UPPER_DOF_COUNT,
    };
    use ed25519_dalek::SigningKey;
    use std::collections::BTreeMap;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    static NEXT_SOCK_ID: AtomicU64 = AtomicU64::new(1);

    fn temp_socket_path(tag: &str) -> PathBuf {
        let id = NEXT_SOCK_ID.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "arkhe-py-bridge-{tag}-{}-{id}.sock",
            std::process::id()
        ))
    }

    fn fail_closed_snapshot(energized: bool, barrier_permitted: bool) -> BusTelemetrySnapshot {
        let ring = RingCycleReport {
            cycle_seq: 1,
            primary_wkc: EXPECTED_RING_WKC,
            secondary_wkc: EXPECTED_RING_WKC,
            reconciled_wkc: EXPECTED_RING_WKC,
            expected_wkc: EXPECTED_RING_WKC,
            health: RingHealth::Healthy,
            bidirectional_active: false,
            dc_offset_ns: 0,
            upper: GroupRingCycleReport::initial(ActuatorGroup::UpperBody),
            lower: GroupRingCycleReport::initial(ActuatorGroup::LowerBody),
        };
        BusTelemetrySnapshot {
            cycle_seq: 1,
            transport_mode: TransportMode::InMemorySimulation,
            upper_dof_count: UPPER_DOF_COUNT,
            lower_dof_count: LOWER_DOF_COUNT,
            energized,
            barrier_permitted,
            transport_kind: "in-memory-simulation".to_string(),
            hardware_connected: false,
            watchdog_stage: "NOMINAL".to_string(),
            ring,
            upper_ring: ring,
            lower_ring: ring,
            last_cycle_duration_ns: 100_000,
            max_jitter_ns: 10_000,
            joints: Vec::new(),
            fault_events_recorded: 0,
            pending_reconciliations: 0,
        }
    }

    fn build_signed_authorization(
        socket_path: &Path,
        signer: &SigningKey,
        now: i64,
    ) -> AuthorizationRequest {
        let engine = [11u8; 32];
        let binary = [12u8; 32];
        let image = format!("sha256:{}", "c".repeat(64));

        let mut spec = ContainerIsolationSpec::hardened_default();
        spec.local_ipc = IpcMediation::RestrictedUnixSocket {
            socket_path: socket_path.to_path_buf(),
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
        qual.sign(signer);

        let binding = ChannelPolicyBinding {
            policy_digest: [14u8; 32],
            image,
            allowed_channels: vec![Channel::LocalIpc],
            isolation: spec,
        };

        AuthorizationRequest {
            effect_id: b"arkhe-python-ethercat-bridge-v1".to_vec(),
            binding,
            qualification: qual,
            observed_engine: engine,
            observed_binary: binary,
            now,
        }
    }

    fn spawn_seam_ipc_server(
        socket_path: PathBuf,
        expected_pubkey: [u8; 32],
        max_requests: usize,
    ) -> thread::JoinHandle<()> {
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("vincular socket Unix de seam");
        thread::spawn(move || {
            let Ok((stream, _)) = listener.accept() else {
                let _ = std::fs::remove_file(&socket_path);
                return;
            };
            let mut writer = stream.try_clone().expect("clonar stream IPC");
            let mut reader = BufReader::new(stream);
            let mut energized = false;
            let mut barrier_permitted = false;

            for _ in 0..max_requests {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let resp = match decode_ethercat_ipc_json::<IpcRequest>(line.trim()) {
                    Ok(IpcRequest::GetSnapshot) => IpcResponse::Telemetry {
                        telemetry: Box::new(fail_closed_snapshot(energized, barrier_permitted)),
                    },
                    Ok(IpcRequest::Authorize { payload }) => {
                        let valid_qual = payload
                            .qualification
                            .verify(
                                &payload.binding.image,
                                payload.binding.isolation.profile_digest(),
                                &expected_pubkey,
                                payload.observed_engine,
                                payload.observed_binary,
                                payload.now,
                            )
                            .is_ok();
                        if valid_qual {
                            energized = true;
                            barrier_permitted = true;
                            IpcResponse::Authorized {
                                telemetry: Box::new(fail_closed_snapshot(
                                    energized,
                                    barrier_permitted,
                                )),
                            }
                        } else {
                            IpcResponse::Error {
                                code: "UNAUTHORIZED".to_string(),
                                message: "qualificação inválida ou expirada".to_string(),
                            }
                        }
                    }
                    Ok(IpcRequest::StepAction { request }) => {
                        if !energized || !barrier_permitted || request.commands.len() != DOF_COUNT {
                            IpcResponse::Error {
                                code: "FAIL_CLOSED".to_string(),
                                message: "sessão não autorizada ou contagem DOF inválida"
                                    .to_string(),
                            }
                        } else {
                            IpcResponse::Telemetry {
                                telemetry: Box::new(fail_closed_snapshot(
                                    energized,
                                    barrier_permitted,
                                )),
                            }
                        }
                    }
                    Ok(IpcRequest::TriggerPreemption { cause, .. }) => {
                        energized = false;
                        barrier_permitted = false;
                        IpcResponse::Preempted {
                            summary: PreemptionSummary {
                                status: "PreemptedUncertain".to_string(),
                                requires_reconciliation: true,
                                all_drives_safe: true,
                                target_id: "ethercat-ring-33dof".to_string(),
                                reason: cause,
                            },
                        }
                    }
                    Ok(IpcRequest::AcknowledgeReconciliation) => IpcResponse::Reconciled,
                    Ok(IpcRequest::Heartbeat) => IpcResponse::Ok,
                    #[cfg(feature = "sim-test-only")]
                    Ok(IpcRequest::InjectCableBreak { .. } | IpcRequest::RepairCable { .. }) => {
                        IpcResponse::Ok
                    }
                    #[cfg(not(feature = "sim-test-only"))]
                    Ok(IpcRequest::InjectCableBreak { .. } | IpcRequest::RepairCable { .. }) => {
                        IpcResponse::Error {
                            code: arkhe_ethercat_types::IPC_ERR_FAULT_INJECTION_DISABLED
                                .to_string(),
                            message: "injeção ou reparo de cabo desabilitado sem sim-test-only"
                                .to_string(),
                        }
                    }
                    Ok(_) => IpcResponse::Error {
                        code: "unsupported_request".to_string(),
                        message: "requisição IPC não suportada pelo servidor seam".to_string(),
                    },
                    Err(err) => IpcResponse::Error {
                        code: "BAD_REQUEST".to_string(),
                        message: err.to_string(),
                    },
                };
                let mut out = serde_json::to_vec(&resp).expect("serializar IpcResponse");
                out.push(b'\n');
                if writer.write_all(&out).is_err() || writer.flush().is_err() {
                    break;
                }
            }
            let _ = std::fs::remove_file(&socket_path);
        })
    }

    #[test]
    fn bridge_session_starts_fail_closed_and_labels_simulation_transport() {
        let sock = temp_socket_path("fail-closed");
        let signer = SigningKey::from_bytes(&[42u8; 32]);
        let pubkey = signer.verifying_key().to_bytes();
        let server = spawn_seam_ipc_server(sock.clone(), pubkey, 4);

        let mut session = EtherCatBridgeSession::connect(&sock).expect("conectar ao socket Unix");
        let snap = session.snapshot().expect("ler snapshot inicial");
        assert!(!snap.energized);
        assert!(!snap.barrier_permitted);
        assert_eq!(snap.transport_kind, "in-memory-simulation");
        assert!(!snap.hardware_connected);
        assert_eq!(snap.upper_dof_count, UPPER_DOF_COUNT);
        assert_eq!(snap.lower_dof_count, LOWER_DOF_COUNT);

        // JSON inválido para StepAction deve falhar fechado antes do envio IPC.
        let step_err = session
            .step_cognitive_action("SCALE_UP_RESOURCES")
            .unwrap_err();
        assert!(step_err.contains("FAIL_CLOSED"));

        let preempt = session
            .trigger_preemption("teste de parada segura")
            .expect("disparar preempção");
        assert_eq!(preempt.status, "PreemptedUncertain");
        assert!(preempt.requires_reconciliation);
        assert!(preempt.all_drives_safe);
        session
            .acknowledge_reconciliation()
            .expect("reconhecer reconciliação");

        drop(session);
        server.join().expect("encerrar servidor seam IPC");
    }

    #[test]
    fn bridge_connect_fails_closed_when_daemon_socket_is_missing() {
        let missing = Path::new("/tmp/arkhe-nonexistent-ethercat-daemon.sock");
        assert!(EtherCatBridgeSession::connect(missing).is_err());
    }

    #[test]
    fn bridge_session_rejects_tampered_and_invalid_authorization_json() {
        let sock = temp_socket_path("auth-reject");
        let signer = SigningKey::from_bytes(&[42u8; 32]);
        let pubkey = signer.verifying_key().to_bytes();
        let server = spawn_seam_ipc_server(sock.clone(), pubkey, 6);

        let sock_str = sock.to_str().expect("caminho UTF-8");
        let ptr = unsafe { arkhe_ethercat_connect(sock_str.as_ptr(), sock_str.len()) };
        assert!(!ptr.is_null());

        let mut out_buf = vec![0u8; 65_536];
        // JSON malformado deve falhar fechado no cliente (código -3).
        let rc_bad_json = unsafe {
            arkhe_ethercat_authorize_json(
                ptr,
                b"{}".as_ptr(),
                2,
                out_buf.as_mut_ptr(),
                out_buf.len(),
            )
        };
        assert_eq!(rc_bad_json, -3);

        // Credencial expirada deve ser rejeitada pelo daemon (código -4).
        let expired = build_signed_authorization(&sock, &signer, 99_999);
        let expired_bytes = serde_json::to_vec(&expired).unwrap();
        let rc_expired = unsafe {
            arkhe_ethercat_authorize_json(
                ptr,
                expired_bytes.as_ptr(),
                expired_bytes.len(),
                out_buf.as_mut_ptr(),
                out_buf.len(),
            )
        };
        assert_eq!(rc_expired, -4);

        // Credencial com assinatura adulterada deve ser rejeitada pelo daemon (código -4).
        let mut tampered = build_signed_authorization(&sock, &signer, 5_000);
        tampered.qualification.signature = "00".repeat(64);
        let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
        let rc_tampered = unsafe {
            arkhe_ethercat_authorize_json(
                ptr,
                tampered_bytes.as_ptr(),
                tampered_bytes.len(),
                out_buf.as_mut_ptr(),
                out_buf.len(),
            )
        };
        assert_eq!(rc_tampered, -4);

        // Estado deve permanecer desenergizado e bloqueado (fail-closed).
        let written =
            unsafe { arkhe_ethercat_snapshot_json(ptr, out_buf.as_mut_ptr(), out_buf.len()) };
        assert!(written > 0);
        let snap: BusTelemetrySnapshot =
            serde_json::from_slice(&out_buf[..written as usize]).unwrap();
        assert!(!snap.energized);
        assert!(!snap.barrier_permitted);

        // Credencial válida autoriza sobre o mesmo socket Unix.
        let valid = build_signed_authorization(&sock, &signer, 5_000);
        let valid_bytes = serde_json::to_vec(&valid).unwrap();
        let written_auth = unsafe {
            arkhe_ethercat_authorize_json(
                ptr,
                valid_bytes.as_ptr(),
                valid_bytes.len(),
                out_buf.as_mut_ptr(),
                out_buf.len(),
            )
        };
        assert!(written_auth > 0);
        let auth_snap: BusTelemetrySnapshot =
            serde_json::from_slice(&out_buf[..written_auth as usize]).unwrap();
        assert!(auth_snap.energized);
        assert!(auth_snap.barrier_permitted);

        unsafe { arkhe_ethercat_session_free(ptr) };
        server.join().expect("encerrar servidor seam IPC");
    }

    #[cfg(feature = "sim-test-only")]
    #[test]
    fn bridge_session_e2e_with_simulated_ethercat_daemon_over_unix_socket() {
        use arkhe_ethercat_bus::{DaemonConfig, EtherCatDaemonHandle};
        use std::os::unix::fs::MetadataExt;

        let sock = temp_socket_path("daemon-e2e");
        let key_bytes = [0x42u8; 32];
        let uid = std::fs::metadata("/proc/self")
            .expect("ler uid do processo atual")
            .uid();
        let (auth_req, pubkey) =
            arkhe_ethercat_bus::ipc::dev_build_signed_authorization(&sock, uid, key_bytes, 5_000);

        let mut cfg = DaemonConfig::simulation(sock.clone(), pubkey);
        cfg.expected_peer_uid = Some(uid);
        let daemon = EtherCatDaemonHandle::spawn(cfg).expect("iniciar daemon EtherCAT simulado");

        let mut session =
            EtherCatBridgeSession::connect(&sock).expect("conectar ao daemon simulado");
        let initial = session.snapshot().expect("snapshot inicial");
        assert!(!initial.energized);
        assert!(!initial.barrier_permitted);

        let authorized = session.authorize(auth_req).expect("autorizar sessão");
        assert!(authorized.energized);
        assert!(authorized.barrier_permitted);
        assert_eq!(authorized.ring.reconciled_wkc, EXPECTED_RING_WKC);
        assert_eq!(authorized.ring.health, RingHealth::Healthy);

        session.inject_cable_break(18).expect("injetar ruptura");
        session.repair_cable(18).expect("reparar ruptura");

        let preempt = session
            .trigger_preemption("teste de parada segura e2e")
            .expect("preempção");
        assert_eq!(preempt.status, "PreemptedUncertain");
        assert!(preempt.requires_reconciliation);
        assert!(preempt.all_drives_safe);
        session.acknowledge_reconciliation().expect("reconciliação");

        drop(session);
        daemon.shutdown();
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn bridge_session_rejects_unknown_fields_and_duplicate_json_keys_fail_closed() {
        let sock = temp_socket_path("strict-json");
        let signer = SigningKey::from_bytes(&[43u8; 32]);
        let pubkey = signer.verifying_key().to_bytes();
        let server = spawn_seam_ipc_server(sock.clone(), pubkey, 4);

        let mut session = EtherCatBridgeSession::connect(&sock).expect("conectar ao socket Unix");

        // 1. AuthorizedStepRequest com campo desconhecido no topo e em JointCommand deve falhar fechado no cliente
        let step_unknown_top = r#"{"sequence":1,"intent_digest":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"policy_digest":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"nonce":1,"issued_at_ms":1,"expires_at_ms":2,"signature_hex":"","commands":[],"extra":1}"#;
        let err_top = session.step_cognitive_action(step_unknown_top).unwrap_err();
        assert!(
            err_top.contains("FAIL_CLOSED"),
            "campo desconhecido em AuthorizedStepRequest deve falhar fechado antes do IPC: {err_top}"
        );

        let step_dup_key = r#"{"sequence":1,"intent_digest":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"policy_digest":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"nonce":1,"nonce":2,"issued_at_ms":1,"expires_at_ms":2,"signature_hex":"","commands":[]}"#;
        let err_dup = session.step_cognitive_action(step_dup_key).unwrap_err();
        assert!(
            err_dup.contains("FAIL_CLOSED"),
            "chave duplicada em AuthorizedStepRequest deve falhar fechado antes do IPC: {err_dup}"
        );

        // 2. AuthorizationRequest com campo desconhecido ou chave duplicada deve falhar fechado no cliente (código -3)
        let sock_str = sock.to_str().expect("caminho UTF-8");
        let ptr = unsafe { arkhe_ethercat_connect(sock_str.as_ptr(), sock_str.len()) };
        assert!(!ptr.is_null());
        let mut out_buf = vec![0u8; 65_536];

        let valid = build_signed_authorization(&sock, &signer, 5_000);
        let mut valid_val = serde_json::to_value(&valid).unwrap();
        valid_val
            .as_object_mut()
            .unwrap()
            .insert("extra_field".to_string(), serde_json::json!(true));
        let auth_unknown_bytes = serde_json::to_vec(&valid_val).unwrap();
        let rc_unknown = unsafe {
            arkhe_ethercat_authorize_json(
                ptr,
                auth_unknown_bytes.as_ptr(),
                auth_unknown_bytes.len(),
                out_buf.as_mut_ptr(),
                out_buf.len(),
            )
        };
        assert_eq!(
            rc_unknown, -3,
            "campo desconhecido em AuthorizationRequest deve retornar -3"
        );

        let valid_json = serde_json::to_string(&valid).unwrap();
        let auth_dup_json = format!("{},\"now\":9999}}", &valid_json[..valid_json.len() - 1]);
        let rc_dup = unsafe {
            arkhe_ethercat_authorize_json(
                ptr,
                auth_dup_json.as_ptr(),
                auth_dup_json.len(),
                out_buf.as_mut_ptr(),
                out_buf.len(),
            )
        };
        assert_eq!(
            rc_dup, -3,
            "chave duplicada em AuthorizationRequest deve retornar -3"
        );

        unsafe { arkhe_ethercat_session_free(ptr) };
        drop(session);
        server.join().expect("encerrar servidor seam IPC");

        // 3. Resposta IpcResponse malformada com campo desconhecido ou chave duplicada deve falhar fechado no cliente
        let bad_resp_sock = temp_socket_path("strict-resp");
        let _ = std::fs::remove_file(&bad_resp_sock);
        let listener = UnixListener::bind(&bad_resp_sock).expect("vincular socket de resposta");
        let bad_resp_sock_server = bad_resp_sock.clone();
        let bad_server = thread::spawn(move || {
            let responses = [
                "{\"status\":\"reconciled\",\"extra\":1}\n",
                "{\"status\":\"ok\",\"status\":\"reconciled\"}\n",
            ];
            for raw_resp in responses {
                let (mut stream, _) = listener.accept().expect("aceitar cliente");
                let mut reader = BufReader::new(stream.try_clone().expect("clonar stream"));
                let mut req_line = String::new();
                let _ = reader.read_line(&mut req_line);
                let _ = stream.write_all(raw_resp.as_bytes());
                let _ = stream.flush();
            }
            let _ = std::fs::remove_file(&bad_resp_sock_server);
        });

        let mut s1 =
            EtherCatBridgeSession::connect(&bad_resp_sock).expect("conectar para resp unknown");
        assert!(
            s1.acknowledge_reconciliation().is_err(),
            "IpcResponse com campo desconhecido deve ser rejeitada fail-closed"
        );
        drop(s1);

        let mut s2 =
            EtherCatBridgeSession::connect(&bad_resp_sock).expect("conectar para resp dup");
        assert!(
            s2.acknowledge_reconciliation().is_err(),
            "IpcResponse com chave duplicada deve ser rejeitada fail-closed"
        );
        drop(s2);

        bad_server.join().expect("encerrar servidor de resposta");
    }

    #[test]
    fn ethercat_bridge_session_rejects_oversized_response_without_newline_fail_closed() {
        let mut cursor = std::io::Cursor::new(vec![b'x'; MAX_IPC_FRAME_BYTES + 4096]);
        let helper_err = read_bounded_ethercat_ipc_line(&mut cursor, MAX_IPC_FRAME_BYTES)
            .expect_err("helper deve rejeitar quadro excedente sem newline");
        assert!(
            helper_err.contains("limite máximo"),
            "erro inesperado do helper para quadro excedente: {helper_err}"
        );
        assert_eq!(
            cursor.position(),
            (MAX_IPC_FRAME_BYTES + 1) as u64,
            "leitura IPC não deve consumir nem alocar além de MAX_IPC_FRAME_BYTES + 1 bytes"
        );

        let mut truncated_cursor = std::io::Cursor::new(b"{\"status\":\"ok\"}".to_vec());
        let truncated_err =
            read_bounded_ethercat_ipc_line(&mut truncated_cursor, MAX_IPC_FRAME_BYTES)
                .expect_err("helper deve rejeitar resposta truncada sem delimitador de linha");
        assert!(
            truncated_err.contains("delimitador de linha"),
            "erro inesperado para resposta sem newline: {truncated_err}"
        );

        let sock = temp_socket_path("oversized-no-newline");
        let _ = std::fs::remove_file(&sock);
        let listener =
            UnixListener::bind(&sock).expect("vincular socket Unix para resposta excedente");
        let sock_server = sock.clone();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();

        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                let mut reader = BufReader::new(stream.try_clone().expect("clonar stream"));
                let mut req_line = String::new();
                let _ = reader.read_line(&mut req_line);

                let oversized = vec![b'x'; MAX_IPC_FRAME_BYTES + 4096];
                match stream.write_all(&oversized) {
                    Ok(()) => {
                        let _ = stream.flush();
                    }
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::BrokenPipe
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(err) => panic!("erro inesperado ao gravar resposta excedente: {err}"),
                }
                let _ = done_rx.recv_timeout(Duration::from_secs(5));
            }
            let _ = std::fs::remove_file(&sock_server);
        });

        let mut session = EtherCatBridgeSession::connect(&sock)
            .expect("conectar ao socket Unix de resposta excedente");
        let started = std::time::Instant::now();
        let err = session
            .snapshot()
            .expect_err("resposta IPC excedente sem newline deve falhar fechado");
        let elapsed = started.elapsed();

        drop(session);
        let _ = done_tx.send(());
        server
            .join()
            .expect("encerrar servidor de resposta excedente");

        assert!(
            err.contains("limite máximo"),
            "exchange() deve falhar fechado por limite de quadro (não timeout/alocação ilimitada): {err}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "exchange() deve interromper leitura imediatamente ao atingir MAX_IPC_FRAME_BYTES + 1 bytes (levou {elapsed:?})"
        );
    }
}
