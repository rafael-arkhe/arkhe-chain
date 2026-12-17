//! Cliente IPC fail-closed entre o runtime cognitivo Python (`embodiment.py`)
//! e o daemon RT dedicado `arkhe-ethercat-daemon`.
//!
//! O código Python nunca abre sockets brutos de rede (`AF_PACKET` / `SOCK_RAW`)
//! nem requer `CAP_NET_RAW` ou `CAP_SYS_NICE`. Toda comunicação ocorre sobre o
//! socket Unix restrito (`IpcMediation::RestrictedUnixSocket`) gerenciado pelo
//! daemon Rust, com verificação externa de `BarrierQualification` e `ChannelPolicyBinding`.

use arkhe_ethercat_bus::{
    AuthorizationRequest, AuthorizedStepRequest, BusTelemetrySnapshot, IpcRequest, IpcResponse,
    PreemptionSummary, SafeStopMode, DEFAULT_SOCKET_PATH, MAX_IPC_FRAME_BYTES,
};
use serde::Serialize;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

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

    /// Envia uma ação cognitiva autorizada (`AuthorizedStepRequest` em JSON com `ProceedToken`)
    /// ao daemon RT e retorna o snapshot de 33 DOF pós-ciclo.
    pub fn step_cognitive_action(&mut self, action: &str) -> Result<BusTelemetrySnapshot, String> {
        let request: AuthorizedStepRequest = serde_json::from_str(action).map_err(|err| {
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
    use arkhe_ethercat_bus::ipc::dev_build_signed_authorization;
    use arkhe_ethercat_bus::{DaemonConfig, EtherCatDaemonHandle, TransportMode};
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    const TEST_SIGNING_SEED: [u8; 32] = [42u8; 32];
    const TEST_NOW: i64 = 5_000;

    fn current_euid() -> u32 {
        #[cfg(unix)]
        {
            std::fs::metadata("/proc/self")
                .map(|m| {
                    use std::os::unix::fs::MetadataExt;
                    m.uid()
                })
                .unwrap_or(1000)
        }
        #[cfg(not(unix))]
        {
            1000
        }
    }

    fn unique_socket_dir(tag: &str) -> (PathBuf, PathBuf) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "arkhe-py-bridge-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("criar diretório temporário do socket IPC");
        let sock = dir.join("ethercat.sock");
        (dir, sock)
    }

    fn spawn_sim_daemon(
        tag: &str,
    ) -> (PathBuf, PathBuf, EtherCatDaemonHandle, AuthorizationRequest) {
        let (dir, sock) = unique_socket_dir(tag);
        let (auth, pubkey) = dev_build_signed_authorization(
            sock.clone(),
            current_euid(),
            TEST_SIGNING_SEED,
            TEST_NOW,
        );
        let daemon = EtherCatDaemonHandle::spawn(DaemonConfig::simulation(sock.clone(), pubkey))
            .expect("daemon EtherCAT de simulação deve iniciar");
        (dir, sock, daemon, auth)
    }

    #[test]
    fn bridge_session_starts_fail_closed_and_labels_simulation_transport() {
        let (dir, sock, daemon, _auth) = spawn_sim_daemon("fail-closed");
        let mut session = EtherCatBridgeSession::connect(&sock)
            .expect("ponte deve conectar ao socket Unix do daemon");

        let snap = session.snapshot().expect("snapshot inicial deve responder");
        assert!(!snap.energized);
        assert!(!snap.barrier_permitted);
        assert_eq!(snap.transport_mode, TransportMode::InMemorySimulation);
        assert_eq!(snap.transport_kind, "in-memory-simulation");
        assert!(!snap.hardware_connected);

        drop(session);
        daemon.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bridge_connect_fails_closed_when_daemon_socket_is_missing() {
        let missing = Path::new("/tmp/arkhe-nonexistent-ethercat-daemon.sock");
        assert!(EtherCatBridgeSession::connect(missing).is_err());
    }

    #[test]
    fn bridge_session_rejects_tampered_and_invalid_authorization_json() {
        let (dir, sock, daemon, valid_auth) = spawn_sim_daemon("tamper-auth");
        let sock_str = sock.to_str().expect("caminho UTF-8 válido");

        // C ABI: JSON inválido deve ser rejeitado antes de atingir o daemon (fail-closed).
        let ptr = unsafe { arkhe_ethercat_connect(sock_str.as_ptr(), sock_str.len()) };
        assert!(!ptr.is_null(), "conexão C ABI ao daemon deve suceder");
        let mut out_buf = vec![0u8; 65_536];
        let rc_invalid = unsafe {
            arkhe_ethercat_authorize_json(
                ptr,
                b"{}".as_ptr(),
                2,
                out_buf.as_mut_ptr(),
                out_buf.len(),
            )
        };
        assert_eq!(rc_invalid, -3);
        unsafe { arkhe_ethercat_session_free(ptr) };

        let mut session = EtherCatBridgeSession::connect(&sock)
            .expect("ponte deve conectar ao socket Unix do daemon");

        // Expirada
        let mut expired = valid_auth.clone();
        expired.now = valid_auth.qualification.expires_at + 100;
        assert!(session.authorize(expired).is_err());

        // Assinatura adulterada
        let mut tampered = valid_auth.clone();
        tampered.qualification.signature = "00".repeat(64);
        assert!(session.authorize(tampered).is_err());

        // Assinada por chave não confiável
        let (wrong_key_auth, _) =
            dev_build_signed_authorization(sock.clone(), current_euid(), [99u8; 32], TEST_NOW);
        assert!(session.authorize(wrong_key_auth).is_err());

        // Permanece fail-closed após todas as tentativas inválidas
        let snap = session.snapshot().expect("snapshot pós-rejeição");
        assert!(!snap.energized);
        assert!(!snap.barrier_permitted);

        // Credencial assinada válida autoriza e energiza os 33 drives via daemon
        let authorized = session
            .authorize(valid_auth)
            .expect("autorização válida deve energizar o barramento simulado");
        assert!(authorized.energized);
        assert!(authorized.barrier_permitted);
        assert_eq!(authorized.joints.len(), 33);
        assert_eq!(authorized.transport_mode, TransportMode::InMemorySimulation);

        drop(session);
        daemon.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
