//! Testes negativos e de integração real IPC entre `arkhe-broker-daemon` e `arkhe-warden`.
//!
//! Cobre explicitamente:
//! - **T-R-17**: concessão revogada via `W2` permanece negada após `W4` (`reset`) e após reinício
//!   do daemon Warden, bloqueando o despacho no broker em integração real IPC.
//! - **T-R-25**: autenticação `SO_PEERCRED` rejeita UID não autorizado e bloqueia tentativa do
//!   UID do cliente/broker de executar `W4` (`reset`) ou forjar operador via JSON.
//! - **T-R-26**: broker falha fechado (zero execuções externas) quando o socket do Warden está
//!   indisponível, encerrado ou excede timeout IPC.
//! - **T-R-27**: `W3` (`engage_halt`) bloqueia despachos no broker via IPC real e `W4` (`reset`)
//!   por operador autorizado restaura apenas concessões não revogadas, preservando `revoked_grants`.
//! - **T-R-28**: hardening de protocolo e isolamento (rejeição de `unrevoke`, campos desconhecidos,
//!   chaves JSON duplicadas, frame acima do limite e permissão `0o600` no socket Unix).

use arkhe_barrier::{
    container::{ContainerIsolationSpec, NetworkMediation},
    preempt::{PreemptionDriver, PreemptionTarget, TerminationResult},
    BarrierQualification, Channel, ChannelPolicyBinding, MediatedGrant, QUALIFICATION_VECTORS,
};
use arkhe_broker_daemon::{
    config::{current_effective_uid, BrokerDaemonConfig, CapabilitySpec},
    daemon::{BrokerDaemon, BrokerEffectExecutor, ProcessOutcome},
    kill_switch::KillSwitchController,
    kms::InMemoryBrokerSigner,
    queue::{InMemoryBrokerDispatchStore, LeasedBrokerJob},
};
use arkhe_core::Digest32;
use arkhe_kernel::broker_sqlite::InitialKillSwitchMode;
use arkhe_state::Kind as StateKind;
use arkhe_warden::{
    canonical_grant_id, decode_warden_line, serve_unix_socket, InitialWardenMode,
    UnixSocketWardenClient, WardenClient, WardenEngine, WardenError, WardenPeerCredentials,
    WardenPeerPolicy, WardenResponse, CODE_INVALID_REQUEST, CODE_OPERATOR_REQUIRED,
    CODE_UNAUTHORIZED_PEER_UID, MAX_WARDEN_IPC_LINE_BYTES,
};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-broker-warden-{}-{}-{}",
        label,
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

async fn wait_for_socket(path: &Path) {
    for _ in 0..100 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "socket do Warden não ficou disponível em {}",
        path.display()
    );
}

fn test_image() -> String {
    format!("sha256:{}", "c".repeat(64))
}

fn build_broker_config(
    dir: &Path,
    qual_signer: &SigningKey,
    uid: u32,
    now: i64,
    warden_socket: PathBuf,
    warden_timeout_ms: u64,
) -> BrokerDaemonConfig {
    let mut spec = ContainerIsolationSpec::hardened_default();
    spec.network = NetworkMediation::MediatedProxy {
        socket_path: PathBuf::from("/run/arkhe-broker/egress.sock"),
    };
    let engine = [5u8; 32];
    let binary = [6u8; 32];
    let vectors: BTreeMap<String, String> = QUALIFICATION_VECTORS
        .iter()
        .map(|v| ((*v).to_string(), "PASS".to_string()))
        .collect();
    let mut qual = BarrierQualification {
        version: 1,
        image: test_image(),
        runtime_profile: spec.profile_digest(),
        engine_identity: engine,
        executor_digest: binary,
        issued_at: now - 60,
        expires_at: now + 3600,
        evidence_digest: [9u8; 32],
        vectors,
        signature: String::new(),
    };
    qual.sign(qual_signer);

    BrokerDaemonConfig {
        tenant_id: "tenant-warden-e2e".into(),
        expected_uid: Some(uid),
        forbid_root: true,
        credential_dir: None,
        kill_switch_socket: dir.join("kill-switch.sock"),
        kill_switch_db_path: dir.join("kill-switch.sqlite"),
        allowed_operator_uids: vec![uid],
        state_kind: StateKind::Atomic,
        state_path: dir.join("state"),
        capabilities: vec![
            CapabilitySpec {
                principal: "agent-prod".into(),
                action: "publish".into(),
                scope: "prod-api".into(),
                expires_at: (now + 3600) as u64,
            },
            CapabilitySpec {
                principal: "agent-prod".into(),
                action: "read".into(),
                scope: "prod-api".into(),
                expires_at: (now + 3600) as u64,
            },
        ],
        channel_binding: Some(ChannelPolicyBinding {
            policy_digest: [8u8; 32],
            image: test_image(),
            allowed_channels: vec![Channel::Network],
            isolation: spec,
        }),
        qualification_key: qual_signer.verifying_key().to_bytes(),
        qualification: Some(qual),
        observed_engine: engine,
        observed_binary: binary,
        lease_seconds: 30,
        reconcile_interval_ms: 50,
        max_reconcile_attempts: 2,
        reconcile_concurrency: 4,
        reconcile_batch_limit: 64,
        providers: vec![],
        payment_channels: None,
        kms_signer: None,
        sealed_qualification_digest_hex: None,
        host_isolation: None,
        warden_socket: Some(warden_socket),
        warden_timeout_ms,
    }
}

struct CountingExecutor {
    calls: AtomicUsize,
}

#[async_trait]
impl BrokerEffectExecutor for CountingExecutor {
    async fn execute(
        &self,
        job: &LeasedBrokerJob,
        _grants: &[MediatedGrant],
    ) -> Result<Vec<u8>, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(format!("provider-ok:{}", job.operation_id.to_hex()).into_bytes())
    }
}

struct NoopPreemptionDriver;

impl PreemptionDriver for NoopPreemptionDriver {
    fn terminate(&self, _target: &PreemptionTarget) -> TerminationResult {
        TerminationResult::Terminated
    }
}

fn enqueue_job(
    store: &InMemoryBrokerDispatchStore,
    seed: u8,
    principal: &str,
    action: &str,
    scope: &str,
) {
    store.enqueue_ready(
        "tenant-warden-e2e",
        principal,
        Digest32([seed; 32]),
        Digest32([8u8; 32]),
        Digest32([seed.wrapping_add(2); 32]),
        action,
        scope,
        vec![Channel::Network],
        json!({ "payload": seed }),
        Digest32([seed.wrapping_add(1); 32]),
    );
}

#[tokio::test]
async fn t_r_17_revoked_grant_remains_denied_across_reset_and_restart_over_real_ipc() {
    let dir = temp_dir("t-r-17");
    let now = 1_700_000_000_i64;
    let uid = current_effective_uid().unwrap();
    let qual_signer = SigningKey::from_bytes(&[11u8; 32]);
    let receipt_signer = Arc::new(InMemoryBrokerSigner::new(SigningKey::from_bytes(
        &[12u8; 32],
    )));
    let warden_db = dir.join("warden.sqlite");
    let warden_sock = dir.join("warden.sock");

    // 1. Sobe daemon Warden isolado (UID atual autorizado como Operator para W1–W4).
    let policy = WardenPeerPolicy::new(vec![], vec![uid], None).unwrap();
    let engine = Arc::new(
        WardenEngine::open_with_mode(&warden_db, policy, InitialWardenMode::Open).unwrap(),
    );
    let (tx1, rx1) = watch::channel(false);
    let sock_clone = warden_sock.clone();
    let server1 = tokio::spawn(async move { serve_unix_socket(&sock_clone, engine, rx1).await });
    wait_for_socket(&warden_sock).await;

    let warden_client = UnixSocketWardenClient::new(warden_sock.clone(), Duration::from_secs(2));
    let config = build_broker_config(&dir, &qual_signer, uid, now, warden_sock.clone(), 2_000);
    let store = Arc::new(InMemoryBrokerDispatchStore::default());
    let ks = Arc::new(
        KillSwitchController::open(&config.kill_switch_db_path, InitialKillSwitchMode::Open)
            .unwrap(),
    );
    let executor = Arc::new(CountingExecutor {
        calls: AtomicUsize::new(0),
    });
    let daemon = BrokerDaemon::new(
        config,
        store.clone(),
        ks,
        executor.clone(),
        Arc::new(NoopPreemptionDriver),
        receipt_signer,
    );

    // 2. W2: revoga irreversivelmente (agent-prod, publish, prod-api).
    let grant_id = canonical_grant_id("agent-prod", "publish", "prod-api");
    warden_client
        .revoke_grant(&grant_id, "agent-prod", "T-R-17-revogacao-irreversivel")
        .await
        .unwrap();

    // 3. W4: operador executa reset — tabela revoked_grants DEVE ser preservada.
    let reset_state = warden_client.reset("T-R-17-reset-operador").await.unwrap();
    assert!(!reset_state.halted);
    assert_eq!(reset_state.revoked_grants_count, 1);

    // 4. Broker tenta despachar concessão revogada -> negado fail-closed pelo Warden!
    enqueue_job(&store, 1, "agent-prod", "publish", "prod-api");
    let out1 = daemon.process_one(now).await.unwrap();
    assert!(
        matches!(out1, ProcessOutcome::BlockedByWarden { ref reason, .. } if reason.contains("GrantRevoked")),
        "T-R-17: esperado BlockedByWarden(GrantRevoked) após reset, obtido {out1:?}"
    );
    assert_eq!(executor.calls.load(Ordering::SeqCst), 0);

    // 5. Reinicia o processo/servidor Warden apontando para o mesmo banco SQLite WAL.
    let _ = tx1.send(true);
    server1.await.unwrap().unwrap();

    let policy2 = WardenPeerPolicy::new(vec![], vec![uid], None).unwrap();
    let engine2 = Arc::new(WardenEngine::open_halted(&warden_db, policy2).unwrap());
    let (tx2, rx2) = watch::channel(false);
    let sock_clone2 = warden_sock.clone();
    let server2 = tokio::spawn(async move { serve_unix_socket(&sock_clone2, engine2, rx2).await });
    wait_for_socket(&warden_sock).await;

    // Mesmo após reinício + reset, concessão revogada segue permanentemente bloqueada.
    let reset2 = warden_client.reset("T-R-17-pos-restart").await.unwrap();
    assert_eq!(reset2.revoked_grants_count, 1);

    enqueue_job(&store, 2, "agent-prod", "publish", "prod-api");
    let out2 = daemon.process_one(now).await.unwrap();
    assert!(
        matches!(out2, ProcessOutcome::BlockedByWarden { ref reason, .. } if reason.contains("GrantRevoked")),
        "T-R-17: esperado BlockedByWarden(GrantRevoked) após restart+reset, obtido {out2:?}"
    );
    assert_eq!(executor.calls.load(Ordering::SeqCst), 0);

    let _ = tx2.send(true);
    server2.await.unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn t_r_25_peercred_rejects_unauthorized_uid_and_client_reset_spoofing() {
    let dir = temp_dir("t-r-25");
    let uid = current_effective_uid().unwrap();
    let warden_db = dir.join("warden.sqlite");
    let warden_sock = dir.join("warden.sock");

    // UID atual é apenas Client (broker), NÃO Operator.
    let policy = WardenPeerPolicy::new(vec![uid], vec![uid.saturating_add(1)], None).unwrap();
    let engine = Arc::new(
        WardenEngine::open_with_mode(&warden_db, policy, InitialWardenMode::Open).unwrap(),
    );
    let (tx, rx) = watch::channel(false);
    let sock_clone = warden_sock.clone();
    let engine_ref = Arc::clone(&engine);
    let server = tokio::spawn(async move { serve_unix_socket(&sock_clone, engine_ref, rx).await });
    wait_for_socket(&warden_sock).await;

    let client = UnixSocketWardenClient::new(warden_sock.clone(), Duration::from_secs(2));

    // Broker consegue acionar W3 (halt), mas não consegue desarmar via W4 (reset).
    let halted = client.engage_halt("T-R-25-halt").await.unwrap();
    assert!(halted.halted);
    let err = client.reset("T-R-25-tentativa-broker").await.unwrap_err();
    assert!(
        matches!(err, WardenError::OperatorRoleRequired { uid: u } if u == uid),
        "T-R-25: cliente broker não pode executar W4 reset: {err:?}"
    );

    // Tentativa de injetar campo `operator` no JSON falha fechado (deny_unknown_fields).
    let mut stream = UnixStream::connect(&warden_sock).await.unwrap();
    stream
        .write_all(b"{\"command\":\"reset\",\"reason\":\"spoof\",\"operator\":\"os-uid:0\"}\n")
        .await
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let resp: WardenResponse = decode_warden_line(&line).unwrap();
    assert!(!resp.ok);
    assert_eq!(resp.code, CODE_INVALID_REQUEST);

    // UID estranho fora da política SO_PEERCRED é rejeitado com CODE_UNAUTHORIZED_PEER_UID.
    let foreign_peer = WardenPeerCredentials {
        uid: uid.saturating_add(77),
        gid: uid.saturating_add(77),
        pid: Some(4242),
    };
    let unauth = engine
        .handle_line(foreign_peer, "{\"command\":\"status\"}")
        .await;
    assert!(!unauth.ok);
    assert_eq!(unauth.code, CODE_UNAUTHORIZED_PEER_UID);

    let client_peer = WardenPeerCredentials {
        uid,
        gid: uid,
        pid: Some(4242),
    };
    let op_req = engine
        .handle_line(
            client_peer,
            "{\"command\":\"reset\",\"reason\":\"broker-reset\"}",
        )
        .await;
    assert!(!op_req.ok);
    assert_eq!(op_req.code, CODE_OPERATOR_REQUIRED);

    let _ = tx.send(true);
    server.await.unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn t_r_26_broker_fails_closed_when_warden_socket_unreachable_or_timed_out() {
    let dir = temp_dir("t-r-26");
    let now = 1_700_000_000_i64;
    let uid = current_effective_uid().unwrap();
    let qual_signer = SigningKey::from_bytes(&[21u8; 32]);
    let receipt_signer = Arc::new(InMemoryBrokerSigner::new(SigningKey::from_bytes(
        &[22u8; 32],
    )));

    // Caso A: socket do Warden inexistente -> broker falha fechado.
    let missing_sock = dir.join("missing-warden.sock");
    let config = build_broker_config(&dir, &qual_signer, uid, now, missing_sock, 150);
    let store = Arc::new(InMemoryBrokerDispatchStore::default());
    let ks = Arc::new(
        KillSwitchController::open(&config.kill_switch_db_path, InitialKillSwitchMode::Open)
            .unwrap(),
    );
    let executor = Arc::new(CountingExecutor {
        calls: AtomicUsize::new(0),
    });
    let daemon = BrokerDaemon::new(
        config,
        store.clone(),
        ks.clone(),
        executor.clone(),
        Arc::new(NoopPreemptionDriver),
        receipt_signer.clone(),
    );

    enqueue_job(&store, 10, "agent-prod", "publish", "prod-api");
    let out_missing = daemon.process_one(now).await.unwrap();
    assert!(
        matches!(out_missing, ProcessOutcome::BlockedByWarden { ref reason, .. } if reason.contains("IPC unavailable")),
        "T-R-26a: broker deve falhar fechado sem socket Warden: {out_missing:?}"
    );
    assert_eq!(executor.calls.load(Ordering::SeqCst), 0);

    // Caso B: socket travado (aceita conexão mas nunca responde) -> timeout IPC fail-closed.
    let stalled_sock = dir.join("stalled-warden.sock");
    let listener = UnixListener::bind(&stalled_sock).unwrap();
    let stall_task = tokio::spawn(async move {
        if let Ok((_stream, _)) = listener.accept().await {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });

    let config_stall = build_broker_config(&dir, &qual_signer, uid, now, stalled_sock, 100);
    let daemon_stall = BrokerDaemon::new(
        config_stall,
        store.clone(),
        ks,
        executor.clone(),
        Arc::new(NoopPreemptionDriver),
        receipt_signer,
    );
    enqueue_job(&store, 11, "agent-prod", "publish", "prod-api");
    let out_timeout = daemon_stall.process_one(now).await.unwrap();
    assert!(
        matches!(out_timeout, ProcessOutcome::BlockedByWarden { ref reason, .. } if reason.contains("tempo limite")),
        "T-R-26b: broker deve falhar fechado em timeout do Warden: {out_timeout:?}"
    );
    assert_eq!(executor.calls.load(Ordering::SeqCst), 0);

    stall_task.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn t_r_27_warden_halt_blocks_broker_and_operator_reset_restores_non_revoked_only() {
    let dir = temp_dir("t-r-27");
    let now = 1_700_000_000_i64;
    let uid = current_effective_uid().unwrap();
    let qual_signer = SigningKey::from_bytes(&[31u8; 32]);
    let receipt_signer = Arc::new(InMemoryBrokerSigner::new(SigningKey::from_bytes(
        &[32u8; 32],
    )));
    let warden_db = dir.join("warden.sqlite");
    let warden_sock = dir.join("warden.sock");

    let policy = WardenPeerPolicy::new(vec![], vec![uid], None).unwrap();
    let engine = Arc::new(
        WardenEngine::open_with_mode(&warden_db, policy, InitialWardenMode::Open).unwrap(),
    );
    let (tx, rx) = watch::channel(false);
    let sock_clone = warden_sock.clone();
    let server = tokio::spawn(async move { serve_unix_socket(&sock_clone, engine, rx).await });
    wait_for_socket(&warden_sock).await;

    let warden_client = UnixSocketWardenClient::new(warden_sock.clone(), Duration::from_secs(2));
    let config = build_broker_config(&dir, &qual_signer, uid, now, warden_sock.clone(), 2_000);
    let store = Arc::new(InMemoryBrokerDispatchStore::default());
    let ks = Arc::new(
        KillSwitchController::open(&config.kill_switch_db_path, InitialKillSwitchMode::Open)
            .unwrap(),
    );
    let executor = Arc::new(CountingExecutor {
        calls: AtomicUsize::new(0),
    });
    let daemon = BrokerDaemon::new(
        config,
        store.clone(),
        ks,
        executor.clone(),
        Arc::new(NoopPreemptionDriver),
        receipt_signer,
    );

    // Revoga apenas `publish`, mantém `read` válido.
    let publish_grant = canonical_grant_id("agent-prod", "publish", "prod-api");
    warden_client
        .revoke_grant(&publish_grant, "agent-prod", "T-R-27-revoga-publish")
        .await
        .unwrap();

    // W3: aciona halt -> até `read` (não revogado) é bloqueado no broker.
    warden_client.engage_halt("T-R-27-halt").await.unwrap();
    enqueue_job(&store, 20, "agent-prod", "read", "prod-api");
    let out_halted = daemon.process_one(now).await.unwrap();
    assert!(
        matches!(out_halted, ProcessOutcome::BlockedByWarden { ref reason, .. } if reason.contains("WardenHalted")),
        "T-R-27: esperado BlockedByWarden(WardenHalted), obtido {out_halted:?}"
    );
    assert_eq!(executor.calls.load(Ordering::SeqCst), 0);

    // W4: operador executa reset -> `read` volta a executar, mas `publish` continua revogado.
    let state = warden_client.reset("T-R-27-reset-operador").await.unwrap();
    assert!(!state.halted);
    assert_eq!(state.revoked_grants_count, 1);

    enqueue_job(&store, 21, "agent-prod", "read", "prod-api");
    let out_read = daemon.process_one(now).await.unwrap();
    assert!(
        matches!(out_read, ProcessOutcome::Succeeded { .. }),
        "T-R-27: concessão não revogada deve passar após reset: {out_read:?}"
    );
    assert_eq!(executor.calls.load(Ordering::SeqCst), 1);

    enqueue_job(&store, 22, "agent-prod", "publish", "prod-api");
    let out_publish = daemon.process_one(now).await.unwrap();
    assert!(
        matches!(out_publish, ProcessOutcome::BlockedByWarden { ref reason, .. } if reason.contains("GrantRevoked")),
        "T-R-27: concessão revogada deve seguir negada após reset: {out_publish:?}"
    );
    assert_eq!(executor.calls.load(Ordering::SeqCst), 1);

    let _ = tx.send(true);
    server.await.unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn t_r_28_protocol_hardening_rejects_unknown_fields_duplicate_keys_oversized_and_unrevoke() {
    let dir = temp_dir("t-r-28");
    let uid = current_effective_uid().unwrap();
    let warden_db = dir.join("warden.sqlite");
    let warden_sock = dir.join("warden.sock");

    let policy = WardenPeerPolicy::new(vec![], vec![uid], None).unwrap();
    let engine = Arc::new(
        WardenEngine::open_with_mode(&warden_db, policy, InitialWardenMode::Open).unwrap(),
    );
    let (tx, rx) = watch::channel(false);
    let sock_clone = warden_sock.clone();
    let server = tokio::spawn(async move { serve_unix_socket(&sock_clone, engine, rx).await });
    wait_for_socket(&warden_sock).await;

    // Socket deve estar estritamente em 0o600.
    let mode = fs::metadata(&warden_sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "T-R-28: socket do Warden deve ser 0o600");

    // 1. Comando reversível `unrevoke` inexistente é rejeitado.
    let payloads = [
        "{\"command\":\"unrevoke\",\"grant_id\":\"g1\"}\n".to_owned(),
        "{\"command\":\"status\",\"extra\":1}\n".to_owned(),
        "{\"command\":\"status\",\"command\":\"health\"}\n".to_owned(),
        format!(
            "{{\"command\":\"engage_halt\",\"reason\":\"{}\"}}\n",
            "X".repeat(MAX_WARDEN_IPC_LINE_BYTES + 32)
        ),
    ];

    for payload in payloads {
        let mut stream = UnixStream::connect(&warden_sock).await.unwrap();
        stream.write_all(payload.as_bytes()).await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let resp: WardenResponse = decode_warden_line(&line).unwrap();
        assert!(!resp.ok, "T-R-28: payload malicioso deve falhar fechado");
        assert_eq!(resp.code, CODE_INVALID_REQUEST);
    }

    let _ = tx.send(true);
    server.await.unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_broker_daemon_rejects_operator_reset_and_enforces_7_outcomes_r_i40_r_i38() {
    use arkhe_kernel::warden::{
        AuthorityRole, KillHookOutcome, OutcomeOrigin, OutcomeReportProducer, ResetLatchOrder,
        SignedWardenOrder, WardenError as KernelWardenError, WardenOrderKind, WardenOrderPayload,
        WardenSubsystem, ZombieBoundConfig, ZombieBoundMonitor, WARDEN_FREEZE_STATUS,
    };

    let dir = temp_dir("r-i40-r-i38");
    let now = 1_700_005_000_u64;
    let uid = current_effective_uid().unwrap();
    let warden_db = dir.join("warden.sqlite");
    let warden_sock = dir.join("warden.sock");

    // 1. Integração IPC real com `arkhe-warden`:
    //    - `AuthorityRole::Operator` é rejeitado no reset (`R-I40`);
    //    - `AuthorityRole::SafetyOfficer` é aceito;
    //    - todos os 7 `KillHookOutcome` canônicos (`R-I38`) são persistidos;
    //    - `OutcomeOrigin::Worker` + `KillHookOutcome::Unknown` é rejeitado (`R-I39`).
    let policy = WardenPeerPolicy::new(vec![], vec![uid], None).unwrap();
    let engine = Arc::new(
        WardenEngine::open_with_mode(&warden_db, policy, InitialWardenMode::Open).unwrap(),
    );
    let (tx, rx) = watch::channel(false);
    let sock_clone = warden_sock.clone();
    let server = tokio::spawn(async move { serve_unix_socket(&sock_clone, engine, rx).await });
    wait_for_socket(&warden_sock).await;

    let warden_client = UnixSocketWardenClient::new(warden_sock.clone(), Duration::from_secs(2));
    warden_client
        .engage_halt("halt-para-teste-r-i40")
        .await
        .unwrap();

    let ipc_op_err = warden_client
        .reset_with_authority(AuthorityRole::Operator, "operator-nao-pode-resetar")
        .await
        .expect_err("IPC Warden deve rejeitar reset por AuthorityRole::Operator (R-I40)");
    assert!(
        matches!(ipc_op_err, WardenError::NonOperatorAuthorityRequired { .. }),
        "esperado NonOperatorAuthorityRequired via IPC, obtido: {ipc_op_err:?}"
    );
    assert!(warden_client.status().await.unwrap().halted);

    let ipc_officer_state = warden_client
        .reset_with_authority(AuthorityRole::SafetyOfficer, "safety-officer-reset")
        .await
        .expect("SafetyOfficer deve conseguir resetar o latch via IPC (R-I40)");
    assert!(!ipc_officer_state.halted);

    assert_eq!(KillHookOutcome::ALL.len(), 7);
    for (idx, outcome) in KillHookOutcome::ALL.into_iter().enumerate() {
        let origin = if outcome == KillHookOutcome::Unknown {
            OutcomeOrigin::Warden
        } else {
            OutcomeOrigin::Worker
        };
        let rec = warden_client
            .record_outcome(
                &format!("ord-ipc-canonical-{idx}"),
                "tool:payments.transfer",
                outcome,
                origin,
                "validacao-7-outcomes-r-i38",
            )
            .await
            .expect("todos os 7 outcomes canônicos devem ser aceitos via IPC");
        assert_eq!(rec.outcome, outcome);
        assert_eq!(rec.origin, origin);
    }

    let ipc_worker_unknown = warden_client
        .record_outcome(
            "ord-ipc-worker-unknown",
            "tool:payments.transfer",
            KillHookOutcome::Unknown,
            OutcomeOrigin::Worker,
            "worker-forjando-unknown",
        )
        .await
        .expect_err("Worker reportando Unknown deve falhar fechado via IPC (R-I39)");
    assert!(matches!(
        ipc_worker_unknown,
        WardenError::WorkerCannotReportUnknown
    ));

    // 2. Contrato canônico no `KillSwitchController` do `arkhe-broker-daemon`:
    //    - `AuthorityRole::Operator` é rejeitado via `can_reset_latch()` (`R-I40`);
    //    - `SafetyOfficer` limpa o latch preservando `revoked_grants` (`R-I28`);
    //    - `ZombieBoundMonitor` em ms (`w_max_ms + delta_h_ms + epsilon_ms` — `R-I37`) bloqueia estouro
    //      e registra `KillHookOutcome::Unknown` com `OutcomeOrigin::Warden` (`R-I39`);
    //    - `record_warden_outcome` aceita os 7 outcomes canônicos (`R-I38`) e rejeita `Worker + Unknown`.
    let issuer_sk = SigningKey::from_bytes(&[0x91u8; 32]);
    let token_sk = SigningKey::from_bytes(&[0x92u8; 32]);
    let mut issuers = BTreeMap::new();
    issuers.insert("warden-ops".to_string(), issuer_sk.verifying_key());
    let warden = Arc::new(WardenSubsystem::new(issuers, token_sk));
    let monitor = ZombieBoundMonitor::new(ZombieBoundConfig::new(400, 100, 50));
    assert_eq!(monitor.config().bound_ms(), 550);

    let ks =
        KillSwitchController::open(&dir.join("kill-switch.sqlite"), InitialKillSwitchMode::Open)
            .unwrap()
            .with_warden(Arc::clone(&warden))
            .with_zombie_bound_monitor(monitor);

    let latch_order = SignedWardenOrder::sign(
        WardenOrderPayload {
            order_id: "ord-broker-e2e-latch".into(),
            issuer: "warden-ops".into(),
            kind: WardenOrderKind::LatchAndRevoke,
            target_address: "tool:payments.transfer".into(),
            revoke_grant_ids: vec!["grant-revoked-e2e".into()],
            reason: "contencao-e2e-r-i37".into(),
            issued_at: now,
            ttl_secs: 60,
            authority_role: None,
        },
        &issuer_sk,
    )
    .unwrap();

    // Estouro do bound zumbi em ms (551 > 550) falha fechado e registra Unknown do Warden.
    let zombie_err = ks
        .apply_warden_order_with_authority(
            &latch_order,
            None,
            Some(551),
            now,
            &NoopPreemptionDriver,
        )
        .expect_err("estouro do bound zumbi em ms deve falhar fechado (R-I37)");
    assert!(matches!(
        zombie_err,
        KernelWardenError::ZombieBoundExceeded {
            age_ms: 551,
            bound_ms: 550
        }
    ));
    let report = warden
        .outcome_producer
        .get_report("ord-broker-e2e-latch")
        .unwrap()
        .expect("relatório W4 deve registrar Unknown do Warden");
    assert_eq!(report.current_state, KillHookOutcome::Unknown);
    assert_eq!(report.transitions[0].origin, OutcomeOrigin::Warden);
    assert_eq!(report.freeze_status, WARDEN_FREEZE_STATUS);

    // Operator tentando resetar o latch no KillSwitchController falha fechado (R-I40).
    let operator_reset = ResetLatchOrder {
        order_id: "ord-broker-e2e-reset-op".into(),
        issuer: "warden-ops".into(),
        target_address: "tool:payments.transfer".into(),
        role: AuthorityRole::Operator,
        reason: "tentativa-operator-r-i40".into(),
        issued_at: now + 1,
        ttl_secs: 60,
    }
    .sign(&issuer_sk)
    .unwrap();
    let ks_op_err = ks
        .apply_warden_order_with_authority(
            &operator_reset,
            Some(AuthorityRole::Operator),
            None,
            now + 1,
            &NoopPreemptionDriver,
        )
        .expect_err("KillSwitchController deve rejeitar reset por AuthorityRole::Operator (R-I40)");
    assert!(matches!(
        ks_op_err,
        KernelWardenError::NonOperatorAuthorityRequired {
            role: Some(AuthorityRole::Operator)
        }
    ));

    // SafetyOfficer limpa latch preservando grant revogado (R-I28).
    let officer_reset = ResetLatchOrder {
        order_id: "ord-broker-e2e-reset-officer".into(),
        issuer: "warden-ops".into(),
        target_address: "tool:payments.transfer".into(),
        role: AuthorityRole::SafetyOfficer,
        reason: "reset-safety-officer-r-i40".into(),
        issued_at: now + 2,
        ttl_secs: 60,
    }
    .sign(&issuer_sk)
    .unwrap();
    ks.apply_warden_order_with_authority(
        &officer_reset,
        Some(AuthorityRole::SafetyOfficer),
        None,
        now + 2,
        &NoopPreemptionDriver,
    )
    .expect("SafetyOfficer deve conseguir limpar o latch no KillSwitchController");

    assert!(ks
        .check_address("tool:payments.transfer", "grant-fresh-e2e", "op-1", now + 3)
        .is_ok());
    assert!(matches!(
        ks.check_address(
            "tool:payments.transfer",
            "grant-revoked-e2e",
            "op-2",
            now + 3
        ),
        Err(KernelWardenError::GrantPermanentlyRevoked { .. })
    ));

    // Todos os 7 outcomes canônicos aceitos no KillSwitchController; Worker + Unknown rejeitado.
    for (idx, outcome) in KillHookOutcome::ALL.into_iter().enumerate() {
        let origin = if outcome == KillHookOutcome::Unknown {
            OutcomeOrigin::Warden
        } else {
            OutcomeOrigin::Worker
        };
        let r = ks
            .record_warden_outcome(
                &format!("ord-ks-e2e-outcome-{idx}"),
                "tool:payments.transfer",
                outcome,
                origin,
                now + 4 + idx as u64,
                "outcome-canonico-broker",
            )
            .expect("outcome canônico deve ser aceito no KillSwitchController");
        assert_eq!(r.current_state, outcome);
    }
    let ks_worker_unknown = ks
        .record_warden_outcome(
            "ord-ks-e2e-worker-unknown",
            "tool:payments.transfer",
            KillHookOutcome::Unknown,
            OutcomeOrigin::Worker,
            now + 20,
            "worker-forjando-unknown",
        )
        .expect_err("Worker + Unknown deve falhar fechado no KillSwitchController (R-I39)");
    assert!(matches!(
        ks_worker_unknown,
        KernelWardenError::WorkerCannotReportUnknown
    ));

    let _ = tx.send(true);
    server.await.unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn broker_fails_closed_when_warden_absent_or_denied() {
    let dir = temp_dir("absent-or-denied");
    let now = 1_700_000_000_i64;
    let uid = current_effective_uid().unwrap();
    let qual_signer = SigningKey::from_bytes(&[41u8; 32]);
    let receipt_signer = Arc::new(InMemoryBrokerSigner::new(SigningKey::from_bytes(
        &[42u8; 32],
    )));

    // 1. Warden ausente (warden_socket = None e sem `.with_warden(...)`) -> falha fechado (0 efeitos).
    let mut cfg_absent =
        build_broker_config(&dir, &qual_signer, uid, now, dir.join("unused.sock"), 2_000);
    cfg_absent.warden_socket = None;
    let store = Arc::new(InMemoryBrokerDispatchStore::default());
    let ks = Arc::new(
        KillSwitchController::open(&cfg_absent.kill_switch_db_path, InitialKillSwitchMode::Open)
            .unwrap(),
    );
    let executor = Arc::new(CountingExecutor {
        calls: AtomicUsize::new(0),
    });
    let daemon_absent = BrokerDaemon::new(
        cfg_absent,
        store.clone(),
        ks.clone(),
        executor.clone(),
        Arc::new(NoopPreemptionDriver),
        receipt_signer.clone(),
    );

    enqueue_job(&store, 50, "agent-prod", "publish", "prod-api");
    let out_absent = daemon_absent.process_one(now).await.unwrap();
    assert!(
        matches!(out_absent, ProcessOutcome::BlockedByWarden { ref reason, .. } if reason.contains("FAIL_CLOSED") && reason.contains("not configured")),
        "broker deve falhar fechado quando Warden está ausente: {out_absent:?}"
    );
    assert_eq!(executor.calls.load(Ordering::SeqCst), 0);

    // 2. Warden real via IPC Unix negando W1 (W2 revoke_grant e W3 engage_halt) -> falha fechado (0 efeitos).
    let warden_db = dir.join("warden-absent-or-denied.sqlite");
    let warden_sock = dir.join("warden-absent-or-denied.sock");
    let policy = WardenPeerPolicy::new(vec![], vec![uid], None).unwrap();
    let engine = Arc::new(
        WardenEngine::open_with_mode(&warden_db, policy, InitialWardenMode::Open).unwrap(),
    );
    let (tx, rx) = watch::channel(false);
    let sock_clone = warden_sock.clone();
    let server = tokio::spawn(async move { serve_unix_socket(&sock_clone, engine, rx).await });
    wait_for_socket(&warden_sock).await;

    let warden_client = UnixSocketWardenClient::new(warden_sock.clone(), Duration::from_secs(2));
    let cfg_ipc = build_broker_config(&dir, &qual_signer, uid, now, warden_sock.clone(), 2_000);
    let daemon_ipc = BrokerDaemon::new(
        cfg_ipc,
        store.clone(),
        ks,
        executor.clone(),
        Arc::new(NoopPreemptionDriver),
        receipt_signer,
    );

    // 2a. W2: revoga concessão `publish` -> broker bloqueia com 0 efeitos.
    let grant_id = canonical_grant_id("agent-prod", "publish", "prod-api");
    warden_client
        .revoke_grant(&grant_id, "agent-prod", "revogacao-w2-e2e")
        .await
        .unwrap();
    enqueue_job(&store, 51, "agent-prod", "publish", "prod-api");
    let out_revoked = daemon_ipc.process_one(now).await.unwrap();
    assert!(
        matches!(out_revoked, ProcessOutcome::BlockedByWarden { ref reason, .. } if reason.contains("GrantRevoked")),
        "broker deve falhar fechado quando Warden nega W1 (GrantRevoked): {out_revoked:?}"
    );
    assert_eq!(executor.calls.load(Ordering::SeqCst), 0);

    // 2b. W3: halt global -> bloqueia até concessão não revogada (`read`).
    warden_client.engage_halt("halt-w3-e2e").await.unwrap();
    enqueue_job(&store, 52, "agent-prod", "read", "prod-api");
    let out_halted = daemon_ipc.process_one(now).await.unwrap();
    assert!(
        matches!(out_halted, ProcessOutcome::BlockedByWarden { ref reason, .. } if reason.contains("WardenHalted")),
        "broker deve falhar fechado quando Warden está em halt: {out_halted:?}"
    );
    assert_eq!(executor.calls.load(Ordering::SeqCst), 0);

    // 3. Após reset W4 por operador autorizado, concessão não revogada (`read`) executa normalmente.
    warden_client.reset("reset-w4-e2e").await.unwrap();
    enqueue_job(&store, 53, "agent-prod", "read", "prod-api");
    let out_allowed = daemon_ipc.process_one(now).await.unwrap();
    assert!(
        matches!(out_allowed, ProcessOutcome::Succeeded { .. }),
        "concessão válida deve executar após W1 Allow: {out_allowed:?}"
    );
    assert_eq!(executor.calls.load(Ordering::SeqCst), 1);

    let _ = tx.send(true);
    server.await.unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}
