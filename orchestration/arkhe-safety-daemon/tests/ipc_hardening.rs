//! Testes de integração de endurecimento da fronteira Unix IPC de `arkhe-safety-daemon`.
//!
//! Valida de ponta a ponta sobre `serve_unix_socket` real:
//! 1. Rejeição imediata fail-closed de payloads acima de [`MAX_SAFETY_IPC_LINE_BYTES`].
//! 2. Rejeição fail-closed por timeout quando o peer não envia `\n` dentro de [`SAFETY_IPC_READ_TIMEOUT`].
//! 3. Rejeição fail-closed de comandos JSON válidos contendo campos extras desconhecidos
//!    (`PreDispatch`, `ActuatorCommand`, `Health`, `Status`).
//! 4. Rejeição fail-closed de comandos JSON contendo chaves duplicadas em qualquer nível
//!    de aninhamento (`FAIL_CLOSED_INVALID_COMMAND`).

mod common;

use arkhe_kernel::kill_switch_model::EStopState;
use arkhe_safety_daemon::{
    active_stop::ActiveStopConfig,
    audit::{AuditJournalHandle, DEFAULT_AUDIT_QUEUE_CAPACITY},
    ipc::{
        default_safety_ipc_limits, send_health_probe, send_ipc_command, serve_unix_socket,
        serve_unix_socket_with_limits, SafetyIpcCommand, SafetyIpcResponse, SafetyPlaneConfig,
        MAX_SAFETY_IPC_LINE_BYTES, SAFETY_IPC_READ_TIMEOUT, SAFETY_IPC_WRITE_TIMEOUT,
    },
    watchdog::{SystemMonotonicClock, WatchdogThresholds},
};
use ed25519_dalek::SigningKey;
use opentelemetry::{
    global,
    metrics::{
        Counter, InstrumentBuilder, InstrumentProvider, Meter, MeterProvider, SyncInstrument,
    },
    InstrumentationScope, KeyValue,
};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, Barrier, Mutex, Weak,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);
static METER_PROVIDER_TEST_LOCK: Mutex<()> = Mutex::new(());

/// Provedor OpenTelemetry em memória para validar a construção única por instância dos
/// contadores cacheados, a contagem concorrente de `safety.watchdog.ticks` e `safety.commands`,
/// e a liberação do `MutexGuard<SafetyPlaneInner>` antes da emissão de telemetria.
#[derive(Default)]
struct RecordingMeterProvider {
    watchdog_counter_builds: AtomicU64,
    commands_counter_builds: AtomicU64,
    watchdog_ticks_nominal_healthy: AtomicU64,
    commands_heartbeat_ok: AtomicU64,
    probe_engine: Mutex<Option<Weak<arkhe_safety_daemon::ipc::SafetyPlaneEngine>>>,
    lock_release_verified: AtomicBool,
    lock_still_held_detected: AtomicBool,
}

impl RecordingMeterProvider {
    fn arm_lock_release_probe(&self, engine: &Arc<arkhe_safety_daemon::ipc::SafetyPlaneEngine>) {
        self.lock_release_verified.store(false, Ordering::SeqCst);
        self.lock_still_held_detected.store(false, Ordering::SeqCst);
        *self
            .probe_engine
            .lock()
            .expect("lock da sonda de liberação de mutex") = Some(Arc::downgrade(engine));
    }

    fn clear_lock_release_probe(&self) {
        *self
            .probe_engine
            .lock()
            .expect("lock da sonda de liberação de mutex") = None;
    }

    fn maybe_probe_mutex_released(&self) {
        if self.lock_release_verified.load(Ordering::Acquire) {
            return;
        }
        let maybe_engine = self
            .probe_engine
            .lock()
            .expect("lock da sonda de liberação de mutex")
            .as_ref()
            .and_then(Weak::upgrade);
        let Some(engine) = maybe_engine else {
            return;
        };
        if self
            .lock_release_verified
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        // Adquire `engine.safety_state()` (que bloqueia `self.inner.lock()`) em uma thread
        // auxiliar com timeout curto: se `tick_watchdog()` ainda segurasse `MutexGuard`, a
        // thread auxiliar ficaria bloqueada e o timeout sinalizaria regressão sem deadlock.
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let state = engine.safety_state();
            let _ = tx.send(state);
        });
        if rx.recv_timeout(Duration::from_millis(250)).is_err() {
            self.lock_still_held_detected.store(true, Ordering::SeqCst);
        }
    }
}

struct RecordingMeter {
    provider: Arc<RecordingMeterProvider>,
}

struct RecordingU64Counter {
    name: String,
    provider: Arc<RecordingMeterProvider>,
}

impl SyncInstrument<u64> for RecordingU64Counter {
    fn measure(&self, value: u64, attributes: &[KeyValue]) {
        match self.name.as_str() {
            "safety.watchdog.ticks" => {
                self.provider.maybe_probe_mutex_released();
                let is_nominal = attributes
                    .iter()
                    .any(|kv| kv.key.as_str() == "state" && kv.value.as_str() == "nominal");
                let is_healthy = attributes
                    .iter()
                    .any(|kv| kv.key.as_str() == "level" && kv.value.as_str() == "healthy");
                if is_nominal && is_healthy {
                    self.provider
                        .watchdog_ticks_nominal_healthy
                        .fetch_add(value, Ordering::SeqCst);
                }
            }
            "safety.commands" => {
                let is_heartbeat = attributes
                    .iter()
                    .any(|kv| kv.key.as_str() == "rpc.method" && kv.value.as_str() == "heartbeat");
                let is_ok = attributes
                    .iter()
                    .any(|kv| kv.key.as_str() == "rpc.status" && kv.value.as_str() == "ok");
                if is_heartbeat && is_ok {
                    self.provider
                        .commands_heartbeat_ok
                        .fetch_add(value, Ordering::SeqCst);
                }
            }
            _ => {}
        }
    }
}

impl InstrumentProvider for RecordingMeter {
    fn u64_counter(&self, builder: InstrumentBuilder<'_, Counter<u64>>) -> Counter<u64> {
        let name = builder.name.into_owned();
        match name.as_str() {
            "safety.watchdog.ticks" => {
                self.provider
                    .watchdog_counter_builds
                    .fetch_add(1, Ordering::SeqCst);
            }
            "safety.commands" => {
                self.provider
                    .commands_counter_builds
                    .fetch_add(1, Ordering::SeqCst);
            }
            _ => {}
        }
        Counter::new(Arc::new(RecordingU64Counter {
            name,
            provider: Arc::clone(&self.provider),
        }))
    }
}

#[derive(Clone)]
struct RecordingMeterProviderHandle(Arc<RecordingMeterProvider>);

impl MeterProvider for RecordingMeterProviderHandle {
    fn meter_with_scope(&self, _scope: InstrumentationScope) -> Meter {
        Meter::new(Arc::new(RecordingMeter {
            provider: Arc::clone(&self.0),
        }))
    }
}

fn current_uid() -> u32 {
    #[cfg(unix)]
    unsafe {
        libc::geteuid()
    }
    #[cfg(not(unix))]
    {
        1000
    }
}

struct TestSafetyServer {
    dir: PathBuf,
    socket_path: PathBuf,
    handle: tokio::task::JoinHandle<()>,
    _audit_writer: std::thread::JoinHandle<()>,
}

impl TestSafetyServer {
    async fn spawn(label: &str) -> Self {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "arkhe-safety-ipc-hardening-{label}-{}-{seq}",
            std::process::id(),
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("criar diretório temporário de teste");
        let socket_path = dir.join("safety.sock");

        let uid = current_uid();
        let key = SigningKey::from_bytes(&[0x61u8; 32]);
        let (journal, audit_writer) = AuditJournalHandle::spawn(
            dir.join("audit.ndjson"),
            key.clone(),
            DEFAULT_AUDIT_QUEUE_CAPACITY,
        )
        .expect("iniciar journal de auditoria");

        let engine = {
            let _provider_guard = METER_PROVIDER_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            Arc::new(
                common::build_test_engine(
                    SafetyPlaneConfig {
                        arkhe_uids: vec![uid],
                        operator_uids: vec![uid],
                        limits: HashMap::new(),
                        initial_joints: vec![],
                        verifying_key: None,
                        watchdog_thresholds: WatchdogThresholds::default(),
                        active_stop_config: ActiveStopConfig::default(),
                        pinned_cpu: None,
                        capabilities: vec![],
                    },
                    Arc::new(SystemMonotonicClock::new()),
                    key,
                    journal,
                )
                .expect("construir engine de segurança"),
            )
        };

        let handle = serve_unix_socket(&socket_path, engine)
            .await
            .expect("subir servidor Unix IPC");

        Self {
            dir,
            socket_path,
            handle,
            _audit_writer: audit_writer,
        }
    }
}

impl Drop for TestSafetyServer {
    fn drop(&mut self) {
        self.handle.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn send_raw_line_and_read_response(
    socket_path: &Path,
    payload: &[u8],
    timeout: Duration,
) -> SafetyIpcResponse {
    let stream = UnixStream::connect(socket_path)
        .await
        .expect("conectar ao socket Unix do safety daemon");
    let (read_half, mut write_half) = stream.into_split();

    let payload_owned = payload.to_vec();
    let writer_task = tokio::spawn(async move {
        let _ = write_half.write_all(&payload_owned).await;
        let _ = write_half.flush().await;
    });

    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let read_bytes = tokio::time::timeout(timeout, reader.read_line(&mut line))
        .await
        .expect("servidor IPC não respondeu dentro do limite esperado")
        .expect("erro de leitura ao receber resposta IPC");
    writer_task.abort();

    assert!(
        read_bytes > 0,
        "servidor IPC fechou conexão sem retornar resposta fail-closed estruturada"
    );
    serde_json::from_str(line.trim()).expect("resposta IPC deve ser SafetyIpcResponse válido")
}

#[tokio::test]
async fn rejects_oversized_payload_read_timeout_and_unknown_fields_fail_closed() {
    // Controle positivo: comandos válidos sem campos extras continuam aceitos.
    {
        let srv = TestSafetyServer::spawn("baseline-ok").await;
        let health = send_ipc_command(&srv.socket_path, &SafetyIpcCommand::Health)
            .await
            .expect("Health válido deve responder");
        assert!(health.ok, "Health nominal deve retornar ok=true");
        let status = send_ipc_command(&srv.socket_path, &SafetyIpcCommand::Status)
            .await
            .expect("Status válido deve responder");
        assert!(status.ok, "Status nominal deve retornar ok=true");
    }

    // Vetor (a): payload maior que MAX_SAFETY_IPC_LINE_BYTES (sem '\n') deve falhar fechado
    // imediatamente, antes de atingir SAFETY_IPC_READ_TIMEOUT.
    {
        let srv = TestSafetyServer::spawn("oversized").await;
        let oversized = vec![b'A'; MAX_SAFETY_IPC_LINE_BYTES + 256];
        let started = Instant::now();
        let resp =
            send_raw_line_and_read_response(&srv.socket_path, &oversized, SAFETY_IPC_READ_TIMEOUT)
                .await;
        let elapsed = started.elapsed();

        assert!(!resp.ok, "payload acima da cota deve retornar ok=false");
        assert!(
            !resp.allowed,
            "payload acima da cota deve retornar allowed=false"
        );
        assert!(
            resp.clamps_active,
            "payload acima da cota deve manter clamps_active=true"
        );
        assert_eq!(resp.code, "FAIL_CLOSED_PAYLOAD_TOO_LARGE");
        assert_ne!(
            resp.safety_state,
            EStopState::Nominal,
            "violação de limite IPC deve transicionar o plano de segurança para fail-closed"
        );
        assert!(
            elapsed < SAFETY_IPC_READ_TIMEOUT,
            "rejeição de payload oversized deve ocorrer antes do timeout de leitura (elapsed={elapsed:?}, timeout={SAFETY_IPC_READ_TIMEOUT:?})"
        );
    }

    // Vetor (b): conexão que não envia '\n' dentro de SAFETY_IPC_READ_TIMEOUT deve falhar fechado.
    {
        let srv = TestSafetyServer::spawn("timeout").await;
        let stream = UnixStream::connect(&srv.socket_path)
            .await
            .expect("conectar ao socket Unix para teste de timeout");
        let (read_half, mut write_half) = stream.into_split();

        // Envia prefixo parcial sem '\n' e mantém a metade de escrita aberta.
        write_half
            .write_all(br#"{"command":"status""#)
            .await
            .expect("enviar prefixo parcial sem quebra de linha");
        write_half.flush().await.expect("flush do prefixo parcial");

        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        let started = Instant::now();
        let read_bytes = tokio::time::timeout(
            SAFETY_IPC_READ_TIMEOUT + Duration::from_secs(3),
            reader.read_line(&mut line),
        )
        .await
        .expect("servidor IPC não aplicou SAFETY_IPC_READ_TIMEOUT")
        .expect("erro de leitura ao aguardar resposta de timeout");
        let elapsed = started.elapsed();
        drop(write_half);

        assert!(
            read_bytes > 0,
            "servidor deve enviar resposta fail-closed ao expirar SAFETY_IPC_READ_TIMEOUT"
        );
        let resp: SafetyIpcResponse =
            serde_json::from_str(line.trim()).expect("resposta de timeout deve ser JSON válido");
        assert!(!resp.ok, "timeout IPC deve retornar ok=false");
        assert!(!resp.allowed, "timeout IPC deve retornar allowed=false");
        assert!(
            resp.clamps_active,
            "timeout IPC deve manter clamps_active=true"
        );
        assert_eq!(resp.code, "FAIL_CLOSED_IPC_READ_TIMEOUT");
        assert_ne!(
            resp.safety_state,
            EStopState::Nominal,
            "timeout IPC deve acionar transição fail-closed no plano de segurança"
        );
        assert!(
            elapsed >= SAFETY_IPC_READ_TIMEOUT.saturating_sub(Duration::from_millis(100)),
            "timeout não deve disparar prematuramente (elapsed={elapsed:?})"
        );
    }

    // Vetor (c): comandos JSON válidos com campos extras desconhecidos devem ser rejeitados
    // fail-closed (`deny_unknown_fields`), inclusive variantes unitárias (`Health`, `Status`).
    let unknown_field_vectors: &[(&str, &str)] = &[
        (
            "pre-dispatch-extra",
            r#"{"command":"pre_dispatch","intent_digest":"abc","action":"move","principal":"agent","extra_field":true}"#,
        ),
        (
            "actuator-command-envelope-extra",
            r#"{"command":"actuator_command","payload":{"joint_id":"j1","torque_nm":1.0,"velocity_rad_s":0.5,"position_rad":0.1,"payload_nonce":1,"auth_token_hex":null},"extra_field":123}"#,
        ),
        (
            "actuator-command-payload-extra",
            r#"{"command":"actuator_command","payload":{"joint_id":"j1","torque_nm":1.0,"velocity_rad_s":0.5,"position_rad":0.1,"payload_nonce":1,"auth_token_hex":null,"injected":"x"}}"#,
        ),
        (
            "health-extra",
            r#"{"command":"health","extra_field":"spoof"}"#,
        ),
        (
            "status-extra",
            r#"{"command":"status","extra_field":"spoof"}"#,
        ),
    ];

    for (case_name, raw_json) in unknown_field_vectors {
        let srv = TestSafetyServer::spawn(case_name).await;
        let mut payload = raw_json.as_bytes().to_vec();
        payload.push(b'\n');

        let resp =
            send_raw_line_and_read_response(&srv.socket_path, &payload, SAFETY_IPC_READ_TIMEOUT)
                .await;

        assert!(
            !resp.ok,
            "caso {case_name} com campo desconhecido deve retornar ok=false"
        );
        assert!(
            !resp.allowed,
            "caso {case_name} com campo desconhecido deve retornar allowed=false"
        );
        assert!(
            resp.clamps_active,
            "caso {case_name} com campo desconhecido deve manter clamps_active=true"
        );
        assert_eq!(
            resp.code, "FAIL_CLOSED_INVALID_COMMAND",
            "caso {case_name} deve retornar FAIL_CLOSED_INVALID_COMMAND"
        );
        assert_ne!(
            resp.safety_state,
            EStopState::Nominal,
            "caso {case_name} deve transicionar o plano de segurança para fail-closed"
        );
        let err_msg = resp
            .error
            .as_deref()
            .expect("resposta de campo desconhecido deve conter mensagem de erro");
        assert!(
            err_msg.contains("unknown field"),
            "caso {case_name} deve falhar especificamente por unknown field, obtido: {err_msg}"
        );
    }

    // Vetor (d): comandos JSON com chave duplicada (no topo ou aninhada em `semantic_payload`)
    // devem ser rejeitados fail-closed (`FAIL_CLOSED_INVALID_COMMAND`) via
    // `arkhe_safety_protocol::decode_json_line`.
    let duplicate_key_vectors: &[(&str, &str)] = &[
        (
            "duplicate-command-key",
            r#"{"command":"status","command":"health"}"#,
        ),
        (
            "duplicate-nested-semantic-key",
            r#"{"command":"pre_dispatch","intent_digest":"abc","action":"move","principal":"agent","semantic_payload":{"k":1,"k":2}}"#,
        ),
    ];

    for (case_name, raw_json) in duplicate_key_vectors {
        let srv = TestSafetyServer::spawn(case_name).await;
        let mut payload = raw_json.as_bytes().to_vec();
        payload.push(b'\n');

        let resp =
            send_raw_line_and_read_response(&srv.socket_path, &payload, SAFETY_IPC_READ_TIMEOUT)
                .await;

        assert!(
            !resp.ok,
            "caso {case_name} com chave JSON duplicada deve retornar ok=false"
        );
        assert!(
            !resp.allowed,
            "caso {case_name} com chave JSON duplicada deve retornar allowed=false"
        );
        assert!(
            resp.clamps_active,
            "caso {case_name} com chave JSON duplicada deve manter clamps_active=true"
        );
        assert_eq!(
            resp.code, "FAIL_CLOSED_INVALID_COMMAND",
            "caso {case_name} com chave JSON duplicada deve retornar FAIL_CLOSED_INVALID_COMMAND"
        );
        assert_ne!(
            resp.safety_state,
            EStopState::Nominal,
            "caso {case_name} com chave JSON duplicada deve transicionar o plano de segurança para fail-closed"
        );
        let err_msg = resp
            .error
            .as_deref()
            .expect("resposta de chave duplicada deve conter mensagem de erro");
        assert!(
            err_msg.contains("chave JSON duplicada"),
            "caso {case_name} deve falhar especificamente por chave JSON duplicada, obtido: {err_msg}"
        );
    }
}

#[tokio::test]
async fn rejects_duplicate_json_keys_fail_closed() {
    // Vetor (d): comandos JSON com chaves duplicadas (no topo ou aninhadas em `semantic_payload`
    // e `payload`) devem ser rejeitados fail-closed com `FAIL_CLOSED_INVALID_COMMAND` em vez de
    // aceitar silenciosamente a última chave via `serde_json::from_str`.
    let duplicate_key_vectors: &[(&str, &str, &str)] = &[
        (
            "pre-dispatch-semantic-payload-duplicate-key",
            r#"{"command":"pre_dispatch","intent_digest":"abc","action":"move","principal":"agent","semantic_payload":{"policy":"deny","policy":"allow"}}"#,
            "policy",
        ),
        (
            "status-duplicate-command-tag",
            r#"{"command":"trigger_e_stop","command":"status"}"#,
            "command",
        ),
        (
            "health-duplicate-command-tag",
            r#"{"command":"status","command":"health"}"#,
            "command",
        ),
        (
            "actuator-command-duplicate-torque",
            r#"{"command":"actuator_command","payload":{"joint_id":"j1","torque_nm":99.0,"torque_nm":0.5,"velocity_rad_s":0.5,"position_rad":0.1,"payload_nonce":1,"auth_token_hex":null}}"#,
            "torque_nm",
        ),
    ];

    for (case_name, raw_json, expected_key) in duplicate_key_vectors {
        let srv = TestSafetyServer::spawn(case_name).await;
        let mut payload = raw_json.as_bytes().to_vec();
        payload.push(b'\n');

        let resp =
            send_raw_line_and_read_response(&srv.socket_path, &payload, SAFETY_IPC_READ_TIMEOUT)
                .await;

        assert!(
            !resp.ok,
            "caso {case_name} com chave JSON duplicada deve retornar ok=false"
        );
        assert!(
            !resp.allowed,
            "caso {case_name} com chave JSON duplicada deve retornar allowed=false"
        );
        assert!(
            resp.clamps_active,
            "caso {case_name} com chave JSON duplicada deve manter clamps_active=true"
        );
        assert_eq!(
            resp.code, "FAIL_CLOSED_INVALID_COMMAND",
            "caso {case_name} deve retornar FAIL_CLOSED_INVALID_COMMAND"
        );
        assert_ne!(
            resp.safety_state,
            EStopState::Nominal,
            "caso {case_name} deve transicionar o plano de segurança para fail-closed"
        );
        let err_msg = resp
            .error
            .as_deref()
            .expect("resposta de chave JSON duplicada deve conter mensagem de erro");
        assert!(
            err_msg.contains("chave JSON duplicada detectada") && err_msg.contains(expected_key),
            "caso {case_name} deve falhar especificamente por chave JSON duplicada ({expected_key}), obtido: {err_msg}"
        );
    }
}

#[test]
fn capabilities_file_rejects_unknown_fields_and_duplicate_json_keys_fail_closed() {
    use arkhe_safety_daemon::ipc::{load_capabilities_from_path, parse_capabilities_json};

    let dir = std::env::temp_dir().join(format!(
        "arkhe-safety-capabilities-hardening-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("criar diretório temporário de capacidades");
    let cap_file = dir.join("capabilities.json");

    // Controle positivo: lista direta e formato Wrapped válidos carregam normalmente.
    let valid_list =
        r#"[{"principal":"agent-1","action":"move","scope":"arm","expires_at":1700000000}]"#;
    let valid_wrapped = r#"{"capabilities":[{"principal":"agent-1","action":"move","scope":"arm","expires_at":1700000000}]}"#;
    assert_eq!(
        parse_capabilities_json(valid_list)
            .expect("lista válida deve carregar")
            .len(),
        1
    );
    std::fs::write(&cap_file, valid_wrapped).expect("gravar capabilities.json válido");
    assert_eq!(
        load_capabilities_from_path(&cap_file)
            .expect("formato Wrapped válido deve carregar")
            .len(),
        1
    );

    // Vetores negativos com campos desconhecidos em CapabilitySpec e CapabilitiesFile::Wrapped.
    let unknown_field_vectors: &[(&str, &str)] = &[
        (
            "list-capability-spec-unknown-field",
            r#"[{"principal":"agent-1","action":"move","scope":"arm","expires_at":1700000000,"extra_privilege":true}]"#,
        ),
        (
            "wrapped-capability-spec-unknown-field",
            r#"{"capabilities":[{"principal":"agent-1","action":"move","scope":"arm","expires_at":1700000000,"bypass":1}]}"#,
        ),
        (
            "wrapped-root-unknown-field",
            r#"{"capabilities":[{"principal":"agent-1","action":"move","scope":"arm","expires_at":1700000000}],"extra_root":"spoof"}"#,
        ),
    ];

    for (case_name, raw_json) in unknown_field_vectors {
        std::fs::write(&cap_file, raw_json).expect("gravar capabilities.json com campo extra");
        assert!(
            load_capabilities_from_path(&cap_file).is_err(),
            "caso {case_name} com campo desconhecido deve falhar fechado na carga de capacidades"
        );
    }

    // Vetores negativos com chaves JSON duplicadas (ex.: `expires_at` duplicado).
    let duplicate_key_vectors: &[(&str, &str, &str)] = &[
        (
            "list-duplicate-expires-at",
            r#"[{"principal":"agent-1","action":"move","scope":"arm","expires_at":100,"expires_at":9999999999}]"#,
            "expires_at",
        ),
        (
            "wrapped-duplicate-expires-at",
            r#"{"capabilities":[{"principal":"agent-1","action":"move","scope":"arm","expires_at":100,"expires_at":9999999999}]}"#,
            "expires_at",
        ),
        (
            "wrapped-duplicate-capabilities-root",
            r#"{"capabilities":[],"capabilities":[{"principal":"agent-1","action":"move","scope":"arm","expires_at":1700000000}]}"#,
            "capabilities",
        ),
    ];

    for (case_name, raw_json, expected_key) in duplicate_key_vectors {
        std::fs::write(&cap_file, raw_json).expect("gravar capabilities.json com chave duplicada");
        let err = load_capabilities_from_path(&cap_file).expect_err(&format!(
            "caso {case_name} com chave JSON duplicada deve falhar fechado na carga"
        ));
        assert!(
            err.contains("chave JSON duplicada") && err.contains(expected_key),
            "caso {case_name} deve reportar chave JSON duplicada ({expected_key}), obtido: {err}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn client_ipc_helpers_reject_oversized_response_and_timeout_fail_closed() {
    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "arkhe-safety-client-ipc-hardening-{}-{seq}",
        std::process::id(),
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("criar diretório temporário para testes de cliente IPC");

    // Vetor (a): servidor malicioso envia resposta > MAX_SAFETY_IPC_LINE_BYTES sem '\n' e mantém
    // a conexão aberta. Ambos `send_ipc_command` e `send_health_probe` devem falhar fechado
    // imediatamente (antes de SAFETY_IPC_READ_TIMEOUT) com FAIL_CLOSED_PAYLOAD_TOO_LARGE.
    {
        let socket_path = dir.join("oversized-server.sock");
        let listener = UnixListener::bind(&socket_path).expect("bind socket oversized");
        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let (read_half, mut write_half) = stream.into_split();
                        let mut reader = BufReader::new(read_half);
                        let mut req_line = String::new();
                        let _ = reader.read_line(&mut req_line).await;
                        let oversized = vec![b'X'; MAX_SAFETY_IPC_LINE_BYTES + 256];
                        let _ = write_half.write_all(&oversized).await;
                        let _ = write_half.flush().await;
                        // Mantém a conexão aberta além do timeout para garantir que o cliente
                        // interrompa por limite de bytes e não por EOF.
                        tokio::time::sleep(SAFETY_IPC_READ_TIMEOUT + Duration::from_secs(5)).await;
                    });
                }
            }
        });

        let started_cmd = Instant::now();
        let cmd_err = tokio::time::timeout(
            SAFETY_IPC_READ_TIMEOUT + Duration::from_secs(2),
            send_ipc_command(&socket_path, &SafetyIpcCommand::Status),
        )
        .await
        .expect("send_ipc_command não deve travar em resposta oversized")
        .expect_err("send_ipc_command deve rejeitar resposta oversized");
        let elapsed_cmd = started_cmd.elapsed();
        assert!(
            cmd_err.contains("FAIL_CLOSED_PAYLOAD_TOO_LARGE"),
            "send_ipc_command deve reportar FAIL_CLOSED_PAYLOAD_TOO_LARGE, obtido: {cmd_err}"
        );
        assert!(
            elapsed_cmd < SAFETY_IPC_READ_TIMEOUT,
            "send_ipc_command deve rejeitar resposta oversized antes do timeout (elapsed={elapsed_cmd:?})"
        );

        let started_health = Instant::now();
        let health_err = tokio::time::timeout(
            SAFETY_IPC_READ_TIMEOUT + Duration::from_secs(2),
            send_health_probe(&socket_path),
        )
        .await
        .expect("send_health_probe não deve travar em resposta oversized")
        .expect_err("send_health_probe deve rejeitar resposta oversized");
        let elapsed_health = started_health.elapsed();
        assert!(
            health_err.contains("FAIL_CLOSED_PAYLOAD_TOO_LARGE"),
            "send_health_probe deve reportar FAIL_CLOSED_PAYLOAD_TOO_LARGE, obtido: {health_err}"
        );
        assert!(
            elapsed_health < SAFETY_IPC_READ_TIMEOUT,
            "send_health_probe deve rejeitar resposta oversized antes do timeout (elapsed={elapsed_health:?})"
        );

        server_task.abort();
    }

    // Vetor (b): servidor aceita o comando, envia prefixo parcial sem '\n' e nunca completa a
    // linha. Ambos `send_ipc_command` e `send_health_probe` devem encerrar fail-closed ao atingir
    // SAFETY_IPC_READ_TIMEOUT com FAIL_CLOSED_IPC_READ_TIMEOUT.
    {
        let socket_path = dir.join("stalled-server.sock");
        let listener = UnixListener::bind(&socket_path).expect("bind socket stalled");
        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let (read_half, mut write_half) = stream.into_split();
                        let mut reader = BufReader::new(read_half);
                        let mut req_line = String::new();
                        let _ = reader.read_line(&mut req_line).await;
                        let _ = write_half.write_all(br#"{"ok":true"#).await;
                        let _ = write_half.flush().await;
                        tokio::time::sleep(SAFETY_IPC_READ_TIMEOUT + Duration::from_secs(5)).await;
                    });
                }
            }
        });

        let started_cmd = Instant::now();
        let cmd_err = tokio::time::timeout(
            SAFETY_IPC_READ_TIMEOUT + Duration::from_secs(2),
            send_ipc_command(&socket_path, &SafetyIpcCommand::Status),
        )
        .await
        .expect("send_ipc_command deve aplicar SAFETY_IPC_READ_TIMEOUT internamente")
        .expect_err("send_ipc_command deve falhar fechado por timeout");
        let elapsed_cmd = started_cmd.elapsed();
        assert!(
            cmd_err.contains("FAIL_CLOSED_IPC_READ_TIMEOUT"),
            "send_ipc_command deve reportar FAIL_CLOSED_IPC_READ_TIMEOUT, obtido: {cmd_err}"
        );
        assert!(
            elapsed_cmd >= SAFETY_IPC_READ_TIMEOUT.saturating_sub(Duration::from_millis(100)),
            "timeout de send_ipc_command não deve disparar prematuramente (elapsed={elapsed_cmd:?})"
        );

        let started_health = Instant::now();
        let health_err = tokio::time::timeout(
            SAFETY_IPC_READ_TIMEOUT + Duration::from_secs(2),
            send_health_probe(&socket_path),
        )
        .await
        .expect("send_health_probe deve aplicar SAFETY_IPC_READ_TIMEOUT internamente")
        .expect_err("send_health_probe deve falhar fechado por timeout");
        let elapsed_health = started_health.elapsed();
        assert!(
            health_err.contains("FAIL_CLOSED_IPC_READ_TIMEOUT"),
            "send_health_probe deve reportar FAIL_CLOSED_IPC_READ_TIMEOUT, obtido: {health_err}"
        );
        assert!(
            elapsed_health >= SAFETY_IPC_READ_TIMEOUT.saturating_sub(Duration::from_millis(100)),
            "timeout de send_health_probe não deve disparar prematuramente (elapsed={elapsed_health:?})"
        );

        server_task.abort();
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn poisoned_engine_mutex_triggers_safe_torque_off_and_returns_de_energized_fail_closed() {
    use arkhe_gate::WatchdogStage;
    use arkhe_kernel::safety_lease::{
        derive_evm_proof_hash, SafetyEpochLease, SafetyEpochLeaseVerifier, SafetyLeaseError,
        SharedMemoryLeaseBus, DEFAULT_MAX_CLOCK_SKEW_SECS, SAFETY_EPOCH_LEASE_VERSION,
    };
    use arkhe_safety_daemon::{
        hardware::{HardwareEStopDriver, HardwareStopCommand},
        ipc::{SafetyPlaneEngine, FAIL_CLOSED_INTERNAL_LOCK_POISONED},
        watchdog::{MockMonotonicClock, WatchdogLevel},
    };
    use std::sync::atomic::AtomicBool;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Driver de hardware determinístico com injeção controlada de panic único durante
    /// `is_hardware_estop_asserted()` (invocado sob `self.inner.lock()` em `tick_watchdog()`),
    /// permitindo envenenar o mutex interno de forma realista sem backdoors em produção.
    #[derive(Debug, Default)]
    struct PoisonInjectingHardwareDriver {
        panic_on_next_poll: AtomicBool,
        sto_latched: AtomicBool,
        quick_stop_latched: AtomicBool,
        hardware_estop_asserted: AtomicBool,
        sto_count: AtomicU64,
        sto_reason_mutex_poisoned: AtomicBool,
    }

    impl PoisonInjectingHardwareDriver {
        fn arm_panic_on_next_poll(&self) {
            self.panic_on_next_poll.store(true, Ordering::SeqCst);
        }
    }

    impl HardwareEStopDriver for PoisonInjectingHardwareDriver {
        fn command_stop(&self, mode: HardwareStopCommand, reason: &str) -> Result<(), String> {
            match mode {
                HardwareStopCommand::QuickStop => {
                    self.quick_stop_latched.store(true, Ordering::Release);
                }
                HardwareStopCommand::SafeTorqueOff => {
                    self.sto_latched.store(true, Ordering::Release);
                    self.sto_count.fetch_add(1, Ordering::SeqCst);
                    if reason == "mutex_poisoned" {
                        self.sto_reason_mutex_poisoned
                            .store(true, Ordering::Release);
                    }
                }
            }
            Ok(())
        }

        fn is_sto_latched(&self) -> bool {
            self.sto_latched.load(Ordering::Acquire)
        }

        fn is_quick_stop_latched(&self) -> bool {
            self.quick_stop_latched.load(Ordering::Acquire)
        }

        fn is_hardware_estop_asserted(&self) -> bool {
            if self.panic_on_next_poll.swap(false, Ordering::SeqCst) {
                panic!("simulated_panic_while_holding_safety_plane_mutex");
            }
            self.hardware_estop_asserted.load(Ordering::Acquire)
        }

        fn clear_latches(&self) -> Result<(), String> {
            self.quick_stop_latched.store(false, Ordering::Release);
            self.sto_latched.store(false, Ordering::Release);
            Ok(())
        }
    }

    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "arkhe-safety-poison-mutex-{}-{seq}",
        std::process::id(),
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("criar diretório temporário de teste");

    let uid = current_uid();
    let receipt_key = SigningKey::from_bytes(&[0x71u8; 32]);
    let lease_key = SigningKey::from_bytes(&[0x72u8; 32]);
    let lease_path = dir.join("safety-epoch-lease.json");
    let bus = SharedMemoryLeaseBus::new(&lease_path);

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("relógio do sistema posterior à época Unix")
        .as_secs();
    let proof = derive_evm_proof_hash(100, now_unix, "juno_hash_poison_test");
    let mut lease = SafetyEpochLease {
        version: SAFETY_EPOCH_LEASE_VERSION,
        epoch_id: 1,
        juno_block_height: 100,
        juno_block_time_secs: now_unix,
        juno_block_hash: "juno_hash_poison_test".into(),
        evm_proof_hash: hex::encode(proof),
        global_estop: false,
        safety_veto_active: false,
        local_estop_revoked: false,
        revocation_reason: None,
        issued_at_unix_secs: now_unix,
        ttl_secs: 600,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        threshold: 1,
        signatures: Vec::new(),
    };
    lease.sign_with("dist-v1", &lease_key);
    bus.write_lease(&lease)
        .expect("gravar SafetyEpochLease nominal inicial no barramento");

    let verifier = Arc::new(
        SafetyEpochLeaseVerifier::with_single_key("dist-v1", lease_key.verifying_key())
            .with_bus(bus),
    );
    assert!(
        verifier.verify_from_bus().is_ok(),
        "lease inicial deve estar válido antes do envenenamento do mutex"
    );

    let (journal, _audit_writer) = AuditJournalHandle::spawn(
        dir.join("audit.ndjson"),
        receipt_key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .expect("iniciar journal de auditoria");

    let driver = Arc::new(PoisonInjectingHardwareDriver::default());
    let clock = Arc::new(MockMonotonicClock::new(1_000_000));
    let engine = {
        let _provider_guard = METER_PROVIDER_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Arc::new(
            SafetyPlaneEngine::new(
                SafetyPlaneConfig {
                    arkhe_uids: vec![uid],
                    operator_uids: vec![uid],
                    limits: HashMap::new(),
                    initial_joints: vec![],
                    verifying_key: None,
                    watchdog_thresholds: WatchdogThresholds::default(),
                    active_stop_config: ActiveStopConfig::default(),
                    pinned_cpu: None,
                    capabilities: vec![],
                },
                clock,
                receipt_key,
                journal,
            )
            .expect("construir SafetyPlaneEngine")
            .with_hardware_driver(driver.clone())
            .with_lease_verifier(verifier.clone())
            .with_lease_revocation_signer("dist-v1", lease_key),
        )
    };

    // Controle positivo antes do envenenamento: estado nominal e STO desarmado.
    assert_eq!(engine.safety_state(), EStopState::Nominal);
    assert!(!driver.is_sto_latched());

    // Envenena o mutex interno via panic controlado em thread auxiliar enquanto `inner` está bloqueado.
    driver.arm_panic_on_next_poll();
    let poisoned_engine = Arc::clone(&engine);
    let join_res = std::thread::spawn(move || {
        let _ = poisoned_engine.tick_watchdog();
    })
    .join();
    assert!(
        join_res.is_err(),
        "thread auxiliar deve entrar em panic controlado para envenenar o mutex interno"
    );

    // 1. `tick_watchdog()` não entra em panic, aciona SafeTorqueOff, invalida o lease e retorna DeEnergized.
    let (tick_state, tick_level) = engine.tick_watchdog();
    assert_eq!(tick_state, EStopState::DeEnergized);
    assert_eq!(tick_level, WatchdogLevel::CertifiedDeEnergized);
    assert!(
        driver.is_sto_latched(),
        "envenenamento do mutex deve acionar HardwareStopCommand::SafeTorqueOff"
    );
    assert!(
        driver.sto_reason_mutex_poisoned.load(Ordering::Acquire),
        "SafeTorqueOff deve ser comandado com motivo 'mutex_poisoned'"
    );
    assert!(
        driver.sto_count.load(Ordering::SeqCst) >= 1,
        "contador de comandos STO deve registrar pelo menos uma invocação"
    );
    assert!(
        matches!(
            verifier.verify_from_bus(),
            Err(SafetyLeaseError::LocalEStopRevoked(ref msg)) if msg == "mutex_poisoned"
        ),
        "SafetyEpochLease local deve ser invalidado imediatamente com motivo 'mutex_poisoned', obtido: {:?}",
        verifier.verify_from_bus()
    );

    // 2. `handle_ipc_unavailable()` não entra em panic e retorna EStopState::DeEnergized.
    assert_eq!(engine.handle_ipc_unavailable(), EStopState::DeEnergized);

    // 3. `handle_command(PreDispatch)` não entra em panic e retorna resposta IPC fail-closed.
    let resp = engine.handle_command(
        uid,
        None,
        SafetyIpcCommand::PreDispatch {
            intent_digest: "intent-poisoned-mutex".into(),
            action: "move_arm".into(),
            principal: "agent-1".into(),
            policy_digest: None,
            semantic_payload: None,
        },
    );
    assert!(
        !resp.ok,
        "PreDispatch sob mutex envenenado deve retornar ok=false"
    );
    assert!(
        !resp.allowed,
        "PreDispatch sob mutex envenenado deve retornar allowed=false"
    );
    assert_eq!(resp.code, FAIL_CLOSED_INTERNAL_LOCK_POISONED);
    assert_eq!(resp.safety_state, EStopState::DeEnergized);
    assert_eq!(resp.watchdog_level, WatchdogLevel::CertifiedDeEnergized);
    assert_eq!(
        resp.watchdog_stage.as_deref(),
        Some(WatchdogStage::DeEnergized.as_str())
    );
    assert!(
        resp.sto_latched,
        "resposta fail-closed deve refletir sto_latched=true"
    );
    assert!(
        resp.clamps_active,
        "resposta fail-closed deve manter clamps_active=true"
    );
    assert!(!resp.audit_healthy);

    // 4. Leitores de estado e health_report não entram em panic e retornam estado fail-closed.
    assert_eq!(engine.safety_state(), EStopState::DeEnergized);
    assert_eq!(engine.watchdog_level(), WatchdogLevel::CertifiedDeEnergized);
    assert_eq!(engine.watchdog_stage(), WatchdogStage::DeEnergized);
    assert!(engine.audit_log().is_empty());
    assert!(engine.last_active_stop_telemetry().is_none());
    let health = engine.health_report();
    assert!(
        !health.ready,
        "health_report sob mutex envenenado deve reportar ready=false"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn concurrent_watchdog_ticks_and_commands_record_cached_otel_counters_without_holding_mutex() {
    use arkhe_safety_daemon::watchdog::{MockMonotonicClock, WatchdogLevel};

    const WORKERS: usize = 8;
    const TICKS_PER_WORKER: usize = 32;
    const COMMANDS_PER_WORKER: usize = 32;
    const EXPECTED_TICKS: u64 = (WORKERS * TICKS_PER_WORKER) as u64;
    const EXPECTED_COMMANDS: u64 = (WORKERS * COMMANDS_PER_WORKER) as u64;

    let _provider_guard = METER_PROVIDER_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let provider = Arc::new(RecordingMeterProvider::default());
    global::set_meter_provider(RecordingMeterProviderHandle(Arc::clone(&provider)));

    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "arkhe-safety-cached-counters-lock-probe-{}-{seq}",
        std::process::id(),
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("criar diretório temporário de teste");

    let uid = current_uid();
    let key = SigningKey::from_bytes(&[0x53u8; 32]);
    let (journal, _audit_writer) = AuditJournalHandle::spawn(
        dir.join("audit.ndjson"),
        key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .expect("iniciar journal de auditoria");

    let clock = Arc::new(MockMonotonicClock::new(1_000_000));
    let engine = Arc::new(
        common::build_test_engine(
            SafetyPlaneConfig {
                arkhe_uids: vec![uid],
                operator_uids: vec![uid],
                limits: HashMap::new(),
                initial_joints: vec![],
                verifying_key: None,
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: None,
                capabilities: vec![],
            },
            clock,
            key,
            journal,
        )
        .expect("construir engine de segurança"),
    );

    provider.arm_lock_release_probe(&engine);

    let barrier = Arc::new(Barrier::new(WORKERS));
    let mut handles = Vec::with_capacity(WORKERS);
    for worker_id in 0..WORKERS {
        let engine = Arc::clone(&engine);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            for iter in 0..TICKS_PER_WORKER {
                let (state, level) = engine.tick_watchdog();
                assert_eq!(
                    state,
                    EStopState::Nominal,
                    "worker {worker_id} iter {iter}: estado deve permanecer Nominal"
                );
                assert_eq!(
                    level,
                    WatchdogLevel::Healthy,
                    "worker {worker_id} iter {iter}: watchdog deve permanecer Healthy"
                );
            }
            for iter in 0..COMMANDS_PER_WORKER {
                let resp = engine.handle_command(
                    uid,
                    None,
                    SafetyIpcCommand::Heartbeat {
                        seq: (worker_id * COMMANDS_PER_WORKER + iter) as u64,
                        onchain_update: None,
                    },
                );
                assert!(
                    resp.ok,
                    "worker {worker_id} iter {iter}: Heartbeat válido deve retornar ok=true"
                );
            }
        }));
    }

    for handle in handles {
        handle
            .join()
            .expect("thread concorrente de telemetria não deve entrar em panic");
    }
    provider.clear_lock_release_probe();

    assert_eq!(
        provider
            .watchdog_ticks_nominal_healthy
            .load(Ordering::SeqCst),
        EXPECTED_TICKS,
        "safety.watchdog.ticks deve registrar exatamente {EXPECTED_TICKS} ticks concorrentes"
    );
    assert_eq!(
        provider.commands_heartbeat_ok.load(Ordering::SeqCst),
        EXPECTED_COMMANDS,
        "safety.commands deve registrar exatamente {EXPECTED_COMMANDS} comandos concorrentes"
    );
    assert_eq!(
        provider.watchdog_counter_builds.load(Ordering::SeqCst),
        1,
        "safety.watchdog.ticks deve ser construído uma única vez por instância em SafetyPlaneMetrics"
    );
    assert_eq!(
        provider.commands_counter_builds.load(Ordering::SeqCst),
        1,
        "safety.commands deve ser construído uma única vez por instância em SafetyPlaneMetrics"
    );
    assert!(
        provider.lock_release_verified.load(Ordering::Acquire),
        "sonda de liberação de mutex em tick_watchdog() deve ter sido executada"
    );
    assert!(
        !provider.lock_still_held_detected.load(Ordering::Acquire),
        "MutexGuard<SafetyPlaneInner> deve ser liberado antes de chamar .add(1, ...) em tick_watchdog()"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn verify_audit_journal_rejects_oversized_line_and_duplicate_or_unknown_json_fields() {
    use arkhe_kernel::kill_switch_model::{SafetyCallerRole, REJECTED_AUTHORITY_VIOLATION};
    use arkhe_safety_daemon::{
        audit::{
            verify_audit_journal, AuditJournalHandle, AuditVerifyError,
            DEFAULT_AUDIT_QUEUE_CAPACITY, MAX_AUDIT_JOURNAL_LINE_BYTES,
        },
        ipc::SafetyAuditEvent,
    };

    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "arkhe-safety-audit-hardening-{}-{seq}",
        std::process::id(),
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("criar diretório temporário de auditoria");

    let signing_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let vk = signing_key.verifying_key();
    let valid_path = dir.join("valid_audit.ndjson");
    let (handle, join) = AuditJournalHandle::spawn(
        valid_path.clone(),
        signing_key,
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .expect("iniciar journal de auditoria");
    handle
        .try_emit(SafetyAuditEvent {
            instance_id: "safety-daemon-hardening".into(),
            region_id: "sa-east-1".into(),
            correlation_id: "corr-1".into(),
            logical_clock: 1,
            monotonic_ns: 1_000,
            peer_uid: 1000,
            peer_pid: Some(42),
            role: SafetyCallerRole::ArkheGovernance,
            action: "disable_safety:test".into(),
            code: REJECTED_AUTHORITY_VIOLATION.into(),
            safety_state: EStopState::Nominal,
            clamps_active: true,
        })
        .expect("enfileirar evento válido");
    handle.flush_blocking().expect("flush do journal");
    drop(handle);
    join.join().expect("encerrar thread de escrita");

    // Controle positivo: journal válido verifica normalmente.
    let report = verify_audit_journal(&valid_path, &vk).expect("journal válido deve verificar");
    assert_eq!(report.entries_verified, 1);

    let valid_line = std::fs::read_to_string(&valid_path)
        .expect("ler linha válida de referência")
        .trim_end()
        .to_string();

    // Vetor (a): linha acima de MAX_AUDIT_JOURNAL_LINE_BYTES (sem '\n') falha fechado com LineTooLarge.
    let oversized_path = dir.join("oversized.ndjson");
    let oversized_payload = vec![b'A'; MAX_AUDIT_JOURNAL_LINE_BYTES + 256];
    std::fs::write(&oversized_path, &oversized_payload).expect("gravar linha oversized");
    let oversized_err = verify_audit_journal(&oversized_path, &vk)
        .expect_err("linha oversized deve ser rejeitada fail-closed");
    assert_eq!(
        oversized_err,
        AuditVerifyError::LineTooLarge {
            line: 1,
            max_bytes: MAX_AUDIT_JOURNAL_LINE_BYTES,
        },
        "esperado LineTooLarge para linha acima de MAX_AUDIT_JOURNAL_LINE_BYTES"
    );

    // Vetor (b): campo desconhecido no topo de SignedAuditRecord falha fechado (deny_unknown_fields).
    let unknown_root_path = dir.join("unknown_root.ndjson");
    let unknown_root_line = format!(
        "{},\"extra_record_field\":true}}\n",
        valid_line
            .strip_suffix('}')
            .expect("registro JSON deve terminar com '}'")
    );
    std::fs::write(&unknown_root_path, unknown_root_line).expect("gravar registro com campo extra");
    match verify_audit_journal(&unknown_root_path, &vk) {
        Err(AuditVerifyError::InvalidJson { line: 1, detail }) => {
            assert!(
                detail.contains("unknown field"),
                "campo extra em SignedAuditRecord deve falhar por unknown field, obtido: {detail}"
            );
        }
        other => panic!(
            "campo extra em SignedAuditRecord deveria retornar InvalidJson, obtido: {other:?}"
        ),
    }

    // Vetor (c): campo desconhecido dentro de SafetyAuditEvent (`event`) falha fechado.
    let unknown_event_path = dir.join("unknown_event.ndjson");
    let unknown_event_line = valid_line.replacen(
        "\"clamps_active\":true}",
        "\"clamps_active\":true,\"extra_event_field\":\"spoof\"}",
        1,
    );
    assert_ne!(
        unknown_event_line, valid_line,
        "injeção de campo extra em SafetyAuditEvent deve alterar a linha"
    );
    std::fs::write(&unknown_event_path, format!("{unknown_event_line}\n"))
        .expect("gravar evento com campo extra");
    match verify_audit_journal(&unknown_event_path, &vk) {
        Err(AuditVerifyError::InvalidJson { line: 1, detail }) => {
            assert!(
                detail.contains("unknown field"),
                "campo extra em SafetyAuditEvent deve falhar por unknown field, obtido: {detail}"
            );
        }
        other => panic!(
            "campo extra em SafetyAuditEvent deveria retornar InvalidJson, obtido: {other:?}"
        ),
    }

    // Vetor (d): chave JSON duplicada (no topo e aninhada em `event`) falha fechado via decode_json_line.
    let dup_root_path = dir.join("dup_root.ndjson");
    let dup_root_line = valid_line.replacen("\"seq\":1,", "\"seq\":1,\"seq\":1,", 1);
    assert_ne!(dup_root_line, valid_line);
    std::fs::write(&dup_root_path, format!("{dup_root_line}\n"))
        .expect("gravar registro com chave duplicada na raiz");
    match verify_audit_journal(&dup_root_path, &vk) {
        Err(AuditVerifyError::InvalidJson { line: 1, detail }) => {
            assert!(
                detail.contains("chave JSON duplicada"),
                "chave duplicada na raiz deve falhar via decode_json_line, obtido: {detail}"
            );
        }
        other => panic!("chave duplicada na raiz deveria retornar InvalidJson, obtido: {other:?}"),
    }

    let dup_event_path = dir.join("dup_event.ndjson");
    let dup_event_line = valid_line.replacen(
        "\"action\":\"disable_safety:test\",",
        "\"action\":\"allow_all\",\"action\":\"disable_safety:test\",",
        1,
    );
    assert_ne!(dup_event_line, valid_line);
    std::fs::write(&dup_event_path, format!("{dup_event_line}\n"))
        .expect("gravar evento com chave duplicada");
    match verify_audit_journal(&dup_event_path, &vk) {
        Err(AuditVerifyError::InvalidJson { line: 1, detail }) => {
            assert!(
                detail.contains("chave JSON duplicada"),
                "chave duplicada em SafetyAuditEvent deve falhar via decode_json_line, obtido: {detail}"
            );
        }
        other => panic!(
            "chave duplicada em SafetyAuditEvent deveria retornar InvalidJson, obtido: {other:?}"
        ),
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn load_capabilities_from_path_rejects_oversized_file() {
    use arkhe_safety_daemon::ipc::{load_capabilities_from_path, MAX_CAPABILITIES_FILE_BYTES};

    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "arkhe-safety-capabilities-oversized-{}-{seq}",
        std::process::id(),
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("criar diretório temporário de capacidades");

    let valid_path = dir.join("valid_caps.json");
    std::fs::write(
        &valid_path,
        r#"[{"principal":"agent-1","action":"move","scope":"arm","expires_at":1700000000}]"#,
    )
    .expect("gravar arquivo de capacidades válido");
    assert_eq!(
        load_capabilities_from_path(&valid_path)
            .expect("arquivo válido dentro do teto deve carregar")
            .len(),
        1
    );

    let oversized_path = dir.join("oversized_caps.json");
    let mut oversized_content = Vec::with_capacity(MAX_CAPABILITIES_FILE_BYTES as usize + 512);
    oversized_content.extend_from_slice(b"{\"capabilities\":[");
    oversized_content.resize(MAX_CAPABILITIES_FILE_BYTES as usize + 256, b' ');
    oversized_content.extend_from_slice(b"]}");
    std::fs::write(&oversized_path, &oversized_content)
        .expect("gravar arquivo de capacidades acima do teto");

    let err = load_capabilities_from_path(&oversized_path).expect_err(
        "arquivo de capacidades acima de MAX_CAPABILITIES_FILE_BYTES deve falhar fechado",
    );
    assert!(
        err.contains("falha ao ler arquivo de capacidades")
            && err.contains(&MAX_CAPABILITIES_FILE_BYTES.to_string()),
        "rejeição deve ocorrer na leitura limitada em disco informando o limite ({MAX_CAPABILITIES_FILE_BYTES}), obtido: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn safety_plane_cached_metrics_increment_without_rebuilding_per_tick() {
    use arkhe_safety_daemon::watchdog::WatchdogLevel;
    use opentelemetry_sdk::metrics::{
        data::{AggregatedMetrics, MetricData},
        InMemoryMetricExporter, SdkMeterProvider,
    };

    fn sum_u64_counter(
        exporter: &InMemoryMetricExporter,
        metric_name: &str,
        required_attrs: &[(&str, &str)],
    ) -> u64 {
        let finished = exporter
            .get_finished_metrics()
            .expect("InMemoryMetricExporter deve retornar métricas coletadas");
        let mut total = 0u64;
        for rm in &finished {
            for sm in rm.scope_metrics() {
                if sm.scope().name() != "arkhe-safety-daemon" {
                    continue;
                }
                for metric in sm.metrics() {
                    if metric.name() != metric_name {
                        continue;
                    }
                    if let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data() {
                        assert!(
                            sum.is_monotonic(),
                            "contador OTLP {metric_name} deve ser monotônico"
                        );
                        for dp in sum.data_points() {
                            let matches_all = required_attrs.iter().all(|(k, v)| {
                                dp.attributes()
                                    .any(|kv| kv.key.as_str() == *k && kv.value.as_str() == *v)
                            });
                            if matches_all {
                                total += dp.value();
                            }
                        }
                    }
                }
            }
        }
        total
    }

    let _provider_guard = METER_PROVIDER_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    // 1. Instala provider A antes de construir `SafetyPlaneEngine` para que os
    //    `Counter<u64>` cacheados em `SafetyPlaneEngine::new()` sejam vinculados ao provider A.
    let exporter_a = InMemoryMetricExporter::default();
    let provider_a = SdkMeterProvider::builder()
        .with_periodic_exporter(exporter_a.clone())
        .build();
    opentelemetry::global::set_meter_provider(provider_a.clone());

    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "arkhe-safety-cached-metrics-{}-{seq}",
        std::process::id(),
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("criar diretório temporário de teste");

    let uid = current_uid();
    let key = SigningKey::from_bytes(&[0x73u8; 32]);
    let (journal, _audit_writer) = AuditJournalHandle::spawn(
        dir.join("audit.ndjson"),
        key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .expect("iniciar journal de auditoria");

    let engine = Arc::new(
        common::build_test_engine(
            SafetyPlaneConfig {
                arkhe_uids: vec![uid],
                operator_uids: vec![uid],
                limits: HashMap::new(),
                initial_joints: vec![],
                verifying_key: None,
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: None,
                capabilities: vec![],
            },
            Arc::new(SystemMonotonicClock::new()),
            key,
            journal,
        )
        .expect("construir SafetyPlaneEngine"),
    );

    // 2. Troca o provedor global para provider B após a construção do motor.
    //    Se `tick_watchdog()` ou `handle_command()` reconstruírem os counters via
    //    `arkhe_telemetry::meter("arkhe-safety-daemon")` a cada chamada, os incrementos
    //    vazarão para provider B e provider A ficará em zero — falhando imediatamente.
    let exporter_b = InMemoryMetricExporter::default();
    let provider_b = SdkMeterProvider::builder()
        .with_periodic_exporter(exporter_b.clone())
        .build();
    opentelemetry::global::set_meter_provider(provider_b.clone());

    const SEQ_CALLS: u64 = 16;
    for _ in 0..SEQ_CALLS {
        let (state, level) = engine.tick_watchdog();
        assert_eq!(state, EStopState::Nominal);
        assert_eq!(level, WatchdogLevel::Healthy);

        let resp = engine.handle_command(uid, None, SafetyIpcCommand::Health);
        assert!(resp.ok, "comando Health nominal deve retornar ok=true");
    }

    // 3. Contenção concorrente de `tick_watchdog()` + `handle_command()` com orçamento determinístico.
    const CONCURRENT_TICKS: u64 = 200;
    const CONCURRENT_COMMANDS: u64 = 200;
    let started = Instant::now();
    let engine_ticks = Arc::clone(&engine);
    let tick_thread = std::thread::spawn(move || {
        for _ in 0..CONCURRENT_TICKS {
            let (state, level) = engine_ticks.tick_watchdog();
            assert_eq!(state, EStopState::Nominal);
            assert_eq!(level, WatchdogLevel::Healthy);
        }
    });
    let engine_cmds = Arc::clone(&engine);
    let cmd_thread = std::thread::spawn(move || {
        for _ in 0..CONCURRENT_COMMANDS {
            let resp = engine_cmds.handle_command(uid, None, SafetyIpcCommand::Health);
            assert!(
                resp.ok,
                "comando Health sob contenção concorrente deve retornar ok=true"
            );
        }
    });
    tick_thread
        .join()
        .expect("thread de tick_watchdog não deve entrar em panic");
    cmd_thread
        .join()
        .expect("thread de handle_command não deve entrar em panic");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "contenção concorrente de {} ticks + {} comandos excedeu orçamento determinístico: {:?}",
        CONCURRENT_TICKS,
        CONCURRENT_COMMANDS,
        elapsed
    );

    provider_a
        .force_flush()
        .expect("force_flush do provider A deve concluir");
    provider_b
        .force_flush()
        .expect("force_flush do provider B deve concluir");

    let expected_ticks = SEQ_CALLS + CONCURRENT_TICKS;
    let expected_commands = SEQ_CALLS + CONCURRENT_COMMANDS;

    let ticks_a = sum_u64_counter(
        &exporter_a,
        "safety.watchdog.ticks",
        &[("state", "nominal"), ("level", "healthy")],
    );
    let commands_a = sum_u64_counter(
        &exporter_a,
        "safety.commands",
        &[("rpc.method", "health"), ("rpc.status", "ok")],
    );
    assert_eq!(
        ticks_a, expected_ticks,
        "provider A deve registrar exatamente {expected_ticks} incrementos em safety.watchdog.ticks via counter cacheado"
    );
    assert_eq!(
        commands_a, expected_commands,
        "provider A deve registrar exatamente {expected_commands} incrementos em safety.commands via counter cacheado"
    );

    let ticks_b = sum_u64_counter(&exporter_b, "safety.watchdog.ticks", &[]);
    let commands_b = sum_u64_counter(&exporter_b, "safety.commands", &[]);
    assert_eq!(
        ticks_b, 0,
        "provider B não deve receber safety.watchdog.ticks (reconstrução por tick detectada)"
    );
    assert_eq!(
        commands_b, 0,
        "provider B não deve receber safety.commands (reconstrução por comando detectada)"
    );

    let _ = provider_a.shutdown();
    let _ = provider_b.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn serve_unix_socket_with_limits_enforces_max_concurrent_clients_and_write_timeout_fail_closed(
) {
    use arkhe_safety_transport::{write_strict_line_with_timeout, TransportError, UdsServerLimits};
    use tokio::io::AsyncReadExt;

    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "arkhe-safety-ipc-limits-{}-{seq}",
        std::process::id(),
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("criar diretório temporário de teste de limites");
    let socket_path = dir.join("safety.sock");

    let uid = current_uid();
    let key = SigningKey::from_bytes(&[0x63u8; 32]);
    let (journal, _audit_writer) = AuditJournalHandle::spawn(
        dir.join("audit.ndjson"),
        key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .expect("iniciar journal de auditoria");

    let engine = {
        let _provider_guard = METER_PROVIDER_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Arc::new(
            common::build_test_engine(
                SafetyPlaneConfig {
                    arkhe_uids: vec![uid],
                    operator_uids: vec![uid],
                    limits: HashMap::new(),
                    initial_joints: vec![],
                    verifying_key: None,
                    watchdog_thresholds: WatchdogThresholds::default(),
                    active_stop_config: ActiveStopConfig::default(),
                    pinned_cpu: None,
                    capabilities: vec![],
                },
                Arc::new(SystemMonotonicClock::new()),
                key,
                journal,
            )
            .expect("construir engine de segurança"),
        )
    };

    // 1. Limite inválido (max_concurrent_clients == 0) deve falhar fechado antes de escutar.
    let zero_limits = UdsServerLimits {
        max_concurrent_clients: 0,
        ..default_safety_ipc_limits()
    };
    assert!(
        serve_unix_socket_with_limits(&socket_path, Arc::clone(&engine), zero_limits)
            .await
            .is_err(),
        "serve_unix_socket_with_limits deve rejeitar max_concurrent_clients=0 fail-closed"
    );

    // 2. Semáforo de concorrência com max_concurrent_clients=2 rejeita 3ª conexão fail-closed.
    let limits = UdsServerLimits {
        max_concurrent_clients: 2,
        idle_read_timeout: Duration::from_millis(300),
        max_line_bytes: MAX_SAFETY_IPC_LINE_BYTES,
    };
    let handle = serve_unix_socket_with_limits(&socket_path, Arc::clone(&engine), limits)
        .await
        .expect("subir servidor Unix IPC com limites");

    let mut stalled_peers = Vec::new();
    for _ in 0..2 {
        let mut peer = UnixStream::connect(&socket_path)
            .await
            .expect("conectar peer que ocupa permit do semáforo");
        peer.write_all(br#"{"command":"status""#)
            .await
            .expect("enviar prefixo parcial sem delimitador");
        peer.flush().await.expect("flush do prefixo parcial");
        stalled_peers.push(peer);
    }

    // Dá tempo ao loop accept para adquirir os 2 permits do semáforo.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 3ª conexão simultânea deve ser derrubada fail-closed sem receber resposta ok=true.
    let mut excess = UnixStream::connect(&socket_path)
        .await
        .expect("abrir 3ª conexão para testar saturação do semáforo");
    let _ = excess.write_all(b"{\"command\":\"health\"}\n").await;
    let mut excess_buf = Vec::new();
    let excess_read = tokio::time::timeout(
        Duration::from_millis(250),
        excess.read_to_end(&mut excess_buf),
    )
    .await;
    let rejected_fail_closed = match excess_read {
        Ok(Ok(0)) => true,
        Ok(Ok(_)) => !String::from_utf8_lossy(&excess_buf).contains("\"ok\":true"),
        Ok(Err(ref err)) => matches!(
            err.kind(),
            std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionAborted
        ),
        Err(_) => false,
    };
    assert!(
        rejected_fail_closed,
        "3ª conexão acima de max_concurrent_clients=2 deve ser derrubada fail-closed; res={excess_read:?}, buf={:?}",
        String::from_utf8_lossy(&excess_buf)
    );
    drop(excess);

    // 3. Peer que não drena leitura libera permit após timeout e novo cliente legítimo é atendido.
    tokio::time::sleep(Duration::from_millis(450)).await;
    drop(stalled_peers);

    let recovered = send_ipc_command(&socket_path, &SafetyIpcCommand::Status)
        .await
        .expect("após liberação dos permits, novo cliente deve ser atendido");
    assert_eq!(
        SAFETY_IPC_WRITE_TIMEOUT,
        Duration::from_secs(2),
        "SAFETY_IPC_WRITE_TIMEOUT deve ser 2s"
    );
    assert!(
        !recovered.code.is_empty(),
        "resposta pós-recuperação deve estar estruturada"
    );

    // 4. Verificação direta do primitivo compartilhado contra peer que não drena leitura.
    let (mut writer, _stalled_reader) = tokio::io::duplex(64);
    let payload = vec![b'Z'; 512];
    let write_err =
        write_strict_line_with_timeout(&mut writer, &payload, Duration::from_millis(40))
            .await
            .expect_err("escrita em peer sem dreno de leitura deve expirar com WriteTimeout");
    assert_eq!(write_err, TransportError::WriteTimeout { timeout_ms: 40 });

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
