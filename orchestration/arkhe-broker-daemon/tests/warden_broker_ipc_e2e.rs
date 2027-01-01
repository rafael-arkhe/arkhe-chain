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
    canonical_grant_id, decode_warden_line, serve_unix_socket, AuthorityRole, InitialWardenMode,
    KillHookOutcome, OutcomeOrigin, ResetLatchOrder, SignedWardenOrder, SqliteWardenStore,
    UnixSocketWardenClient, WardenClient, WardenCommand, WardenEngine, WardenError,
    WardenPeerCredentials, WardenPeerPolicy, WardenResponse, ZombieBoundConfig, ZombieBoundMonitor,
    CODE_INVALID_REQUEST, CODE_NON_OPERATOR_AUTHORITY_REQUIRED, CODE_OPERATOR_REQUIRED,
    CODE_UNAUTHORIZED_PEER_UID, CODE_UNTRUSTED_OUTCOME_ORIGIN, CODE_ZOMBIE_BOUND_EXCEEDED,
    MAX_WARDEN_IPC_LINE_BYTES, WARDEN_GLOBAL_ADDRESS,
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
        warden_zombie_sweep_interval_ms: 1_000,
        allow_insecure_no_warden_for_tests: false,
        allow_insecure_no_agi_envelope_for_tests: true,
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

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn sign_reset_order(
    order_id: &str,
    issuer: &str,
    role: AuthorityRole,
    reason: &str,
    issued_at: u64,
    signing_key: &SigningKey,
) -> SignedWardenOrder {
    ResetLatchOrder {
        order_id: order_id.to_owned(),
        issuer: issuer.to_owned(),
        target_address: WARDEN_GLOBAL_ADDRESS.to_owned(),
        role,
        reason: reason.to_owned(),
        issued_at,
        ttl_secs: 60,
    }
    .sign(signing_key)
    .unwrap()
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
    let safety_officer_sk = SigningKey::from_bytes(&[13u8; 32]);
    let mut trusted_authorities = BTreeMap::new();
    trusted_authorities.insert(
        "safety-officer-t-r-17".to_string(),
        (
            safety_officer_sk.verifying_key(),
            AuthorityRole::SafetyOfficer,
        ),
    );
    let warden_db = dir.join("warden.sqlite");
    let warden_sock = dir.join("warden.sock");

    // 1. Sobe daemon Warden isolado (UID atual autorizado como ResetAuthority para W1–W4).
    let policy = WardenPeerPolicy::new(vec![], vec![], vec![uid], None).unwrap();
    let engine = Arc::new(
        WardenEngine::open_with_mode(&warden_db, policy, InitialWardenMode::Open)
            .unwrap()
            .with_trusted_authorities(trusted_authorities.clone()),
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

    // 3. W4: autoridade não-operador assinada executa reset — tabela revoked_grants DEVE ser preservada.
    let reset_order1 = sign_reset_order(
        "ord-t-r-17-reset-1",
        "safety-officer-t-r-17",
        AuthorityRole::SafetyOfficer,
        "T-R-17-reset-safety-officer",
        current_unix_secs(),
        &safety_officer_sk,
    );
    let reset_state = warden_client
        .reset_with_signed_order(&reset_order1)
        .await
        .unwrap();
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

    let policy2 = WardenPeerPolicy::new(vec![], vec![], vec![uid], None).unwrap();
    let engine2 = Arc::new(
        WardenEngine::open_halted(&warden_db, policy2)
            .unwrap()
            .with_trusted_authorities(trusted_authorities),
    );
    let (tx2, rx2) = watch::channel(false);
    let sock_clone2 = warden_sock.clone();
    let server2 = tokio::spawn(async move { serve_unix_socket(&sock_clone2, engine2, rx2).await });
    wait_for_socket(&warden_sock).await;

    // Mesmo após reinício + reset assinado, concessão revogada segue permanentemente bloqueada.
    let reset_order2 = sign_reset_order(
        "ord-t-r-17-reset-2",
        "safety-officer-t-r-17",
        AuthorityRole::SafetyOfficer,
        "T-R-17-pos-restart",
        current_unix_secs(),
        &safety_officer_sk,
    );
    let reset2 = warden_client
        .reset_with_signed_order(&reset_order2)
        .await
        .unwrap();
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

    // UID atual é apenas Client (broker), NÃO Operator nem ResetAuthority.
    let policy = WardenPeerPolicy::new(
        vec![uid],
        vec![uid.saturating_add(1)],
        vec![uid.saturating_add(2)],
        None,
    )
    .unwrap();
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
    let safety_officer_sk = SigningKey::from_bytes(&[14u8; 32]);
    let signed_reset = sign_reset_order(
        "ord-t-r-25-reset-client",
        "safety-officer-t-r-25",
        AuthorityRole::SafetyOfficer,
        "T-R-25-tentativa-broker",
        current_unix_secs(),
        &safety_officer_sk,
    );
    let halted = client.engage_halt("T-R-25-halt").await.unwrap();
    assert!(halted.halted);
    let err = client
        .reset_with_signed_order(&signed_reset)
        .await
        .unwrap_err();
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
            &serde_json::to_string(&WardenCommand::Reset {
                signed_order: signed_reset,
            })
            .unwrap(),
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
    let safety_officer_sk = SigningKey::from_bytes(&[33u8; 32]);
    let mut trusted_authorities = BTreeMap::new();
    trusted_authorities.insert(
        "safety-officer-t-r-27".to_string(),
        (
            safety_officer_sk.verifying_key(),
            AuthorityRole::SafetyOfficer,
        ),
    );
    let warden_db = dir.join("warden.sqlite");
    let warden_sock = dir.join("warden.sock");

    let policy = WardenPeerPolicy::new(vec![], vec![], vec![uid], None).unwrap();
    let engine = Arc::new(
        WardenEngine::open_with_mode(&warden_db, policy, InitialWardenMode::Open)
            .unwrap()
            .with_trusted_authorities(trusted_authorities),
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

    // W4: autoridade assinada executa reset -> `read` volta a executar, mas `publish` continua revogado.
    let reset_order = sign_reset_order(
        "ord-t-r-27-reset-1",
        "safety-officer-t-r-27",
        AuthorityRole::SafetyOfficer,
        "T-R-27-reset-safety-officer",
        current_unix_secs(),
        &safety_officer_sk,
    );
    let state = warden_client
        .reset_with_signed_order(&reset_order)
        .await
        .unwrap();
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

    let policy = WardenPeerPolicy::new(vec![], vec![], vec![uid], None).unwrap();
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
    //    - ordem assinada por chave `Operator` é rejeitada no reset (`R-I40`);
    //    - ordem assinada por chave `SafetyOfficer` é aceita para `ResetAuthority`;
    //    - os 6 outcomes de worker são persistidos com `origin = Worker` derivado no servidor (`R-I38`);
    //    - `KillHookOutcome::Unknown` via IPC é rejeitado (`R-I39`) e emitido apenas pelo `ZombieBoundMonitor` (`R-I37`).
    let ipc_op_sk = SigningKey::from_bytes(&[0x81u8; 32]);
    let ipc_officer_sk = SigningKey::from_bytes(&[0x82u8; 32]);
    let mut ipc_authorities = BTreeMap::new();
    ipc_authorities.insert(
        "ipc-operator".to_string(),
        (ipc_op_sk.verifying_key(), AuthorityRole::Operator),
    );
    ipc_authorities.insert(
        "ipc-safety-officer".to_string(),
        (ipc_officer_sk.verifying_key(), AuthorityRole::SafetyOfficer),
    );
    let policy = WardenPeerPolicy::new(vec![], vec![], vec![uid], None).unwrap();
    let engine = Arc::new(
        WardenEngine::open_with_mode(&warden_db, policy, InitialWardenMode::Open)
            .unwrap()
            .with_trusted_authorities(ipc_authorities)
            .with_zombie_bound_monitor(arkhe_warden::ZombieBoundMonitor::new(
                ZombieBoundConfig::new(400, 100, 50),
            )),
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

    let now_ipc = current_unix_secs();
    let op_signed_order = sign_reset_order(
        "ord-ipc-op-reset-r-i40",
        "ipc-operator",
        AuthorityRole::Operator,
        "operator-nao-pode-resetar",
        now_ipc,
        &ipc_op_sk,
    );
    let ipc_op_err = warden_client
        .reset_with_signed_order(&op_signed_order)
        .await
        .expect_err("IPC Warden deve rejeitar reset por chave Operator (R-I40)");
    assert!(
        matches!(ipc_op_err, WardenError::NonOperatorAuthorityRequired { .. }),
        "esperado NonOperatorAuthorityRequired via IPC, obtido: {ipc_op_err:?}"
    );
    assert!(warden_client.status().await.unwrap().halted);

    let officer_signed_order = sign_reset_order(
        "ord-ipc-officer-reset-r-i40",
        "ipc-safety-officer",
        AuthorityRole::SafetyOfficer,
        "safety-officer-reset",
        now_ipc,
        &ipc_officer_sk,
    );
    let ipc_officer_state = warden_client
        .reset_with_signed_order(&officer_signed_order)
        .await
        .expect("SafetyOfficer assinado deve conseguir resetar o latch via IPC (R-I40)");
    assert!(!ipc_officer_state.halted);

    assert_eq!(KillHookOutcome::ALL.len(), 7);
    for (idx, outcome) in KillHookOutcome::ALL.into_iter().enumerate() {
        if outcome == KillHookOutcome::Unknown {
            // `Unknown` é exclusivo do servidor Warden via `ZombieBoundMonitor` (`R-I37`/`R-I39`).
            let err = warden_client
                .check_zombie_bound(
                    &format!("ord-ipc-canonical-{idx}"),
                    "tool:payments.transfer",
                    551,
                )
                .await
                .expect_err("estouro do ZombieBoundMonitor deve falhar fechado e gravar Unknown");
            assert!(matches!(
                err,
                WardenError::ZombieBoundExceeded {
                    age_ms: 551,
                    bound_ms: 550
                }
            ));
        } else {
            let rec = warden_client
                .record_outcome(
                    &format!("ord-ipc-canonical-{idx}"),
                    "tool:payments.transfer",
                    outcome,
                    "validacao-7-outcomes-r-i38",
                )
                .await
                .expect("outcomes de worker canônicos devem ser aceitos via IPC");
            assert_eq!(rec.outcome, outcome);
            assert_eq!(rec.origin, OutcomeOrigin::Worker);
        }
    }

    let ipc_worker_unknown = warden_client
        .record_outcome(
            "ord-ipc-worker-unknown",
            "tool:payments.transfer",
            KillHookOutcome::Unknown,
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
    let dir = temp_dir("fail-closed-warden-absent-or-denied");
    let now = 1_700_000_000_i64;
    let uid = current_effective_uid().unwrap();
    let qual_signer = SigningKey::from_bytes(&[41u8; 32]);
    let receipt_signer = Arc::new(InMemoryBrokerSigner::new(SigningKey::from_bytes(
        &[42u8; 32],
    )));

    // 1. Warden ausente (`warden_socket: None`, sem bypass de teste): DEVE falhar fechado
    //    com 0 execuções externas e preservar `FREEZE = NOT_AUTHORIZED`.
    let mut cfg_absent =
        build_broker_config(&dir, &qual_signer, uid, now, dir.join("unused.sock"), 1_000);
    cfg_absent.warden_socket = None;
    cfg_absent.allow_insecure_no_warden_for_tests = false;
    assert!(
        cfg_absent.require_warden_client().is_err(),
        "require_warden_client deve rejeitar configuração sem warden_socket"
    );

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
        matches!(
            out_absent,
            ProcessOutcome::BlockedByWarden { ref reason, .. }
                if reason.contains("FAIL_CLOSED") && reason.contains("FREEZE = NOT_AUTHORIZED")
        ),
        "broker deve falhar fechado quando Warden está ausente: obtido {out_absent:?}"
    );
    assert_eq!(
        executor.calls.load(Ordering::SeqCst),
        0,
        "nenhum efeito externo pode ser executado sem verificação W1 do Warden"
    );

    // 2. Warden real via IPC Unix negando W1 (W2 revoke_grant e W3 engage_halt): DEVE falhar fechado.
    let warden_db = dir.join("warden-denied.sqlite");
    let warden_sock = dir.join("warden-denied.sock");
    let safety_officer_sk = SigningKey::from_bytes(&[0xB2u8; 32]);
    let mut trusted_authorities = BTreeMap::new();
    trusted_authorities.insert(
        "key-safety-officer".to_string(),
        (
            safety_officer_sk.verifying_key(),
            AuthorityRole::SafetyOfficer,
        ),
    );
    let policy = WardenPeerPolicy::new(vec![], vec![], vec![uid], None).unwrap();
    let engine = Arc::new(
        WardenEngine::open_with_mode(&warden_db, policy, InitialWardenMode::Open)
            .unwrap()
            .with_trusted_authorities(trusted_authorities),
    );
    let (tx, rx) = watch::channel(false);
    let sock_clone = warden_sock.clone();
    let server = tokio::spawn(async move { serve_unix_socket(&sock_clone, engine, rx).await });
    wait_for_socket(&warden_sock).await;

    let warden_client = UnixSocketWardenClient::new(warden_sock.clone(), Duration::from_secs(2));
    let cfg_ipc = build_broker_config(&dir, &qual_signer, uid, now, warden_sock, 2_000);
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
        .revoke_grant(&grant_id, "agent-prod", "fail-closed-denied-test")
        .await
        .unwrap();
    enqueue_job(&store, 51, "agent-prod", "publish", "prod-api");
    let out_denied = daemon_ipc.process_one(now).await.unwrap();
    assert!(
        matches!(
            out_denied,
            ProcessOutcome::BlockedByWarden { ref reason, .. }
                if reason.contains("FAIL_CLOSED") && reason.contains("GrantRevoked")
        ),
        "broker deve falhar fechado quando Warden nega W1: obtido {out_denied:?}"
    );
    assert_eq!(
        executor.calls.load(Ordering::SeqCst),
        0,
        "nenhum efeito externo pode ser executado quando Warden nega W1"
    );

    // 2b. W3: halt global -> bloqueia até concessão não revogada (`read`).
    warden_client.engage_halt("halt-w3-e2e").await.unwrap();
    enqueue_job(&store, 52, "agent-prod", "read", "prod-api");
    let out_halted = daemon_ipc.process_one(now).await.unwrap();
    assert!(
        matches!(
            out_halted,
            ProcessOutcome::BlockedByWarden { ref reason, .. }
                if reason.contains("FAIL_CLOSED") && reason.contains("WardenHalted")
        ),
        "broker deve falhar fechado quando Warden está em halt: {out_halted:?}"
    );
    assert_eq!(executor.calls.load(Ordering::SeqCst), 0);

    // 3. Após reset W4 assinado por autoridade não-operadora (`SafetyOfficer`), concessão não revogada (`read`) executa normalmente.
    let reset_order = sign_reset_order(
        "ord-w4-reset-absent-or-denied",
        "key-safety-officer",
        AuthorityRole::SafetyOfficer,
        "reset-w4-e2e",
        current_unix_secs(),
        &safety_officer_sk,
    );
    warden_client
        .reset_with_signed_order(&reset_order)
        .await
        .unwrap();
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

#[tokio::test]
async fn test_ipc_operator_peer_cannot_spoof_safety_officer_reset_r_i40() {
    let dir = temp_dir("r-i40-operator-spoof");
    let uid = current_effective_uid().unwrap();
    let reset_authority_uid = uid.saturating_add(10);
    let warden_db = dir.join("warden.sqlite");
    let warden_sock = dir.join("warden.sock");

    // Política com interseção entre operator_uids e reset_authority_uids falha fechado.
    let overlap_err = WardenPeerPolicy::new(vec![], vec![uid], vec![uid], None).unwrap_err();
    assert!(matches!(
        overlap_err,
        WardenError::OverlappingPeerRoleUids { uid: u } if u == uid
    ));

    let safety_officer_sk = SigningKey::from_bytes(&[0xB1u8; 32]);
    let custodian_sk = SigningKey::from_bytes(&[0xB2u8; 32]);
    let mut trusted_authorities = BTreeMap::new();
    trusted_authorities.insert(
        "key-safety-officer".to_string(),
        (
            safety_officer_sk.verifying_key(),
            AuthorityRole::SafetyOfficer,
        ),
    );
    trusted_authorities.insert(
        "key-custodian-quorum".to_string(),
        (custodian_sk.verifying_key(), AuthorityRole::CustodianQuorum),
    );

    // Peer atual autenticado via SO_PEERCRED como Operator (disjunto de ResetAuthority).
    let policy = WardenPeerPolicy::new(vec![], vec![uid], vec![reset_authority_uid], None).unwrap();
    let engine = Arc::new(
        WardenEngine::open_with_mode(&warden_db, policy, InitialWardenMode::Open)
            .unwrap()
            .with_trusted_authorities(trusted_authorities),
    );
    let (tx, rx) = watch::channel(false);
    let sock_clone = warden_sock.clone();
    let engine_ref = Arc::clone(&engine);
    let server = tokio::spawn(async move { serve_unix_socket(&sock_clone, engine_ref, rx).await });
    wait_for_socket(&warden_sock).await;

    let operator_client = UnixSocketWardenClient::new(warden_sock.clone(), Duration::from_secs(2));
    operator_client
        .engage_halt("halt-para-teste-spoof-r-i40")
        .await
        .unwrap();

    let now_secs = current_unix_secs();

    // Operator tentando resetar via IPC real mesmo portando ordem assinada por SafetyOfficer DEVE falhar fechado.
    let officer_order = sign_reset_order(
        "ord-spoof-op-peer-1",
        "key-safety-officer",
        AuthorityRole::SafetyOfficer,
        "operator-tentando-forjar-safety-officer",
        now_secs,
        &safety_officer_sk,
    );
    let spoof_err = operator_client
        .reset_with_signed_order(&officer_order)
        .await
        .expect_err("peer Operator não pode executar reset via SO_PEERCRED (R-I40)");
    assert!(
        matches!(spoof_err, WardenError::NonOperatorAuthorityRequired { .. }),
        "esperado NonOperatorAuthorityRequired, obtido: {spoof_err:?}"
    );
    assert!(
        operator_client.status().await.unwrap().halted,
        "latch de halt deve permanecer ativo após tentativa de spoofing por Operator"
    );

    // Mesmo via JSON bruto com CustodianQuorum assinado, peer Operator falha fechado.
    let quorum_order = sign_reset_order(
        "ord-spoof-op-peer-2",
        "key-custodian-quorum",
        AuthorityRole::CustodianQuorum,
        "spoof-custodian",
        now_secs,
        &custodian_sk,
    );
    let mut stream = UnixStream::connect(&warden_sock).await.unwrap();
    let raw_cmd = serde_json::to_string(&WardenCommand::Reset {
        signed_order: quorum_order,
    })
    .unwrap();
    stream
        .write_all(format!("{raw_cmd}\n").as_bytes())
        .await
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let resp: WardenResponse = decode_warden_line(&line).unwrap();
    assert!(!resp.ok);
    assert_eq!(resp.code, CODE_NON_OPERATOR_AUTHORITY_REQUIRED);

    // Apenas um peer autenticado como ResetAuthority via SO_PEERCRED com ordem assinada consegue limpar o latch.
    let reset_peer = WardenPeerCredentials {
        uid: reset_authority_uid,
        gid: reset_authority_uid,
        pid: Some(4242),
    };
    let reset_resp = engine
        .handle_line(
            reset_peer,
            &serde_json::to_string(&WardenCommand::Reset {
                signed_order: officer_order,
            })
            .unwrap(),
        )
        .await;
    assert!(
        reset_resp.ok,
        "peer ResetAuthority com ordem assinada deve conseguir limpar latch: {reset_resp:?}"
    );
    assert!(!reset_resp.state.unwrap().halted);

    let _ = tx.send(true);
    server.await.unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_ipc_reset_requires_signed_non_operator_order_r_i40() {
    let dir = temp_dir("ipc-reset-signed-r-i40");
    let uid = current_effective_uid().unwrap();
    let warden_db = dir.join("warden.sqlite");
    let warden_sock = dir.join("warden.sock");

    let operator_sk = SigningKey::from_bytes(&[0xA1u8; 32]);
    let safety_officer_sk = SigningKey::from_bytes(&[0xA2u8; 32]);
    let custodian_sk = SigningKey::from_bytes(&[0xA3u8; 32]);
    let attacker_sk = SigningKey::from_bytes(&[0xA4u8; 32]);

    let mut trusted_authorities = BTreeMap::new();
    trusted_authorities.insert(
        "key-operator".to_string(),
        (operator_sk.verifying_key(), AuthorityRole::Operator),
    );
    trusted_authorities.insert(
        "key-safety-officer".to_string(),
        (
            safety_officer_sk.verifying_key(),
            AuthorityRole::SafetyOfficer,
        ),
    );
    trusted_authorities.insert(
        "key-custodian-quorum".to_string(),
        (custodian_sk.verifying_key(), AuthorityRole::CustodianQuorum),
    );

    let policy = WardenPeerPolicy::new(vec![], vec![], vec![uid], None).unwrap();
    let engine = Arc::new(
        WardenEngine::open_halted(&warden_db, policy)
            .unwrap()
            .with_trusted_authorities(trusted_authorities),
    );
    let (tx, rx) = watch::channel(false);
    let sock_clone = warden_sock.clone();
    let server = tokio::spawn(async move { serve_unix_socket(&sock_clone, engine, rx).await });
    wait_for_socket(&warden_sock).await;

    let client = UnixSocketWardenClient::new(warden_sock.clone(), Duration::from_secs(2));
    assert!(client.status().await.unwrap().halted);

    let now_secs = current_unix_secs();

    // 1. JSON legado com `authority_role` em texto claro sem `signed_order` falha fechado.
    let mut stream = UnixStream::connect(&warden_sock).await.unwrap();
    stream
        .write_all(
            b"{\"command\":\"reset\",\"reason\":\"plaintext-spoof\",\"authority_role\":\"SAFETY_OFFICER\"}\n",
        )
        .await
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let plaintext_resp: WardenResponse = decode_warden_line(&line).unwrap();
    assert!(!plaintext_resp.ok);
    assert_eq!(plaintext_resp.code, CODE_INVALID_REQUEST);

    // 2. Ordem assinada por chave `Operator` (papel `Operator`) é rejeitada (R-I40).
    let op_order = sign_reset_order(
        "ord-r-i40-op-1",
        "key-operator",
        AuthorityRole::Operator,
        "operator-attempt",
        now_secs,
        &operator_sk,
    );
    let op_err = client
        .reset_with_signed_order(&op_order)
        .await
        .expect_err("chave Operator não pode resetar o latch (R-I40)");
    assert!(matches!(
        op_err,
        WardenError::NonOperatorAuthorityRequired { .. }
    ));
    assert!(client.status().await.unwrap().halted);

    // 3. Chave `Operator` tentando forjar `authority_role = SafetyOfficer` no payload é rejeitada!
    let forged_role_order = sign_reset_order(
        "ord-r-i40-op-forged-role",
        "key-operator",
        AuthorityRole::SafetyOfficer,
        "operator-forging-safety-officer",
        now_secs,
        &operator_sk,
    );
    let forged_role_err = client
        .reset_with_signed_order(&forged_role_order)
        .await
        .expect_err("chave Operator forjando SafetyOfficer no payload deve falhar fechado (R-I40)");
    assert!(matches!(
        forged_role_err,
        WardenError::NonOperatorAuthorityRequired { .. }
    ));
    assert!(client.status().await.unwrap().halted);

    // 4. Ordem assinada por chave não confiável / atacante com issuer de SafetyOfficer falha fechado.
    let bad_sig_order = sign_reset_order(
        "ord-r-i40-bad-sig",
        "key-safety-officer",
        AuthorityRole::SafetyOfficer,
        "attacker-key",
        now_secs,
        &attacker_sk,
    );
    let bad_sig_err = client
        .reset_with_signed_order(&bad_sig_order)
        .await
        .expect_err("assinatura inválida deve falhar fechado");
    assert!(matches!(
        bad_sig_err,
        WardenError::InvalidOrderSignature { .. }
    ));

    // 5. Ordem de emissor desconhecido falha fechado.
    let unknown_issuer_order = sign_reset_order(
        "ord-r-i40-unknown-issuer",
        "key-unknown",
        AuthorityRole::SafetyOfficer,
        "unknown-issuer",
        now_secs,
        &attacker_sk,
    );
    let unknown_err = client
        .reset_with_signed_order(&unknown_issuer_order)
        .await
        .expect_err("emissor desconhecido deve falhar fechado");
    assert!(matches!(
        unknown_err,
        WardenError::UnauthorizedIssuer { .. }
    ));

    // 6. Ordem expirada (fora da janela de frescor) falha fechado.
    let stale_order = sign_reset_order(
        "ord-r-i40-stale",
        "key-safety-officer",
        AuthorityRole::SafetyOfficer,
        "stale-order",
        now_secs.saturating_sub(120),
        &safety_officer_sk,
    );
    let stale_err = client
        .reset_with_signed_order(&stale_order)
        .await
        .expect_err("ordem expirada deve falhar fechado");
    assert!(matches!(stale_err, WardenError::StaleOrder { .. }));

    // 7. Ordem válida assinada por `SafetyOfficer` limpa o latch e bloqueia replay do mesmo order_id.
    let valid_officer_order = sign_reset_order(
        "ord-r-i40-officer-ok",
        "key-safety-officer",
        AuthorityRole::SafetyOfficer,
        "safety-officer-approved-reset",
        now_secs,
        &safety_officer_sk,
    );
    let state_after_officer = client
        .reset_with_signed_order(&valid_officer_order)
        .await
        .expect("SafetyOfficer assinado deve resetar o latch");
    assert!(!state_after_officer.halted);
    assert_eq!(
        state_after_officer.last_reset_authority_role,
        Some(AuthorityRole::SafetyOfficer)
    );

    let replay_err = client
        .reset_with_signed_order(&valid_officer_order)
        .await
        .expect_err("replay do mesmo order_id deve falhar fechado");
    assert!(matches!(replay_err, WardenError::ReplayedOrder { .. }));

    // 8. Reaciona halt e confirma reset válido por `CustodianQuorum`.
    client.engage_halt("rehalt-for-quorum-test").await.unwrap();
    let valid_quorum_order = sign_reset_order(
        "ord-r-i40-quorum-ok",
        "key-custodian-quorum",
        AuthorityRole::CustodianQuorum,
        "custodian-quorum-approved-reset",
        current_unix_secs(),
        &custodian_sk,
    );
    let state_after_quorum = client
        .reset_with_signed_order(&valid_quorum_order)
        .await
        .expect("CustodianQuorum assinado deve resetar o latch");
    assert!(!state_after_quorum.halted);
    assert_eq!(
        state_after_quorum.last_reset_authority_role,
        Some(AuthorityRole::CustodianQuorum)
    );

    let _ = tx.send(true);
    server.await.unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_ipc_client_peer_cannot_spoof_warden_unknown_outcome_r_i39() {
    let dir = temp_dir("r-i39-client-spoof");
    let uid = current_effective_uid().unwrap();
    let warden_db = dir.join("warden.sqlite");
    let warden_sock = dir.join("warden.sock");

    // Peer atual autenticado via SO_PEERCRED como Client.
    let policy = WardenPeerPolicy::new(
        vec![uid],
        vec![uid.saturating_add(1)],
        vec![uid.saturating_add(2)],
        None,
    )
    .unwrap();
    let engine = Arc::new(
        WardenEngine::open_with_mode(&warden_db, policy, InitialWardenMode::Open).unwrap(),
    );
    let (tx, rx) = watch::channel(false);
    let sock_clone = warden_sock.clone();
    let server = tokio::spawn(async move { serve_unix_socket(&sock_clone, engine, rx).await });
    wait_for_socket(&warden_sock).await;

    // 1. Peer Client tentando enviar RecordOutcome { outcome: Unknown, origin: Warden } via JSON bruto
    //    DEVE falhar fechado com CODE_UNTRUSTED_OUTCOME_ORIGIN.
    let mut stream = UnixStream::connect(&warden_sock).await.unwrap();
    let forged_unknown = serde_json::to_string(&WardenCommand::RecordOutcome {
        order_id: "ord-spoof-r-i39".into(),
        target_address: "tool:payments.transfer".into(),
        outcome: KillHookOutcome::Unknown,
        origin: Some(OutcomeOrigin::Warden),
        detail: "client-forjando-warden-unknown".into(),
    })
    .unwrap();
    stream
        .write_all(format!("{forged_unknown}\n").as_bytes())
        .await
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let resp: WardenResponse = decode_warden_line(&line).unwrap();
    assert!(!resp.ok);
    assert_eq!(resp.code, CODE_UNTRUSTED_OUTCOME_ORIGIN);

    // 2. Mesmo com outcome válido (Committed), reivindicar origin = Warden falha fechado.
    let mut stream2 = UnixStream::connect(&warden_sock).await.unwrap();
    let forged_origin = serde_json::to_string(&WardenCommand::RecordOutcome {
        order_id: "ord-spoof-r-i39-origin".into(),
        target_address: "tool:payments.transfer".into(),
        outcome: KillHookOutcome::Committed,
        origin: Some(OutcomeOrigin::Warden),
        detail: "client-forjando-origin-warden".into(),
    })
    .unwrap();
    stream2
        .write_all(format!("{forged_origin}\n").as_bytes())
        .await
        .unwrap();
    let mut reader2 = BufReader::new(stream2);
    let mut line2 = String::new();
    reader2.read_line(&mut line2).await.unwrap();
    let resp2: WardenResponse = decode_warden_line(&line2).unwrap();
    assert!(!resp2.ok);
    assert_eq!(resp2.code, CODE_UNTRUSTED_OUTCOME_ORIGIN);

    // 3. Cliente tipado enviando Unknown (sem origin no JSON) falha fechado com WorkerCannotReportUnknown.
    let client = UnixSocketWardenClient::new(warden_sock.clone(), Duration::from_secs(2));
    let unknown_err = client
        .record_outcome(
            "ord-spoof-r-i39-typed",
            "tool:payments.transfer",
            KillHookOutcome::Unknown,
            "worker-tentando-unknown",
        )
        .await
        .expect_err("Client não pode reportar Unknown via IPC (R-I39)");
    assert!(matches!(
        unknown_err,
        WardenError::WorkerCannotReportUnknown
    ));

    // 4. Outcome legítimo de worker é aceito com origin derivado como Worker pelo servidor.
    let valid = client
        .record_outcome(
            "ord-valid-r-i39",
            "tool:payments.transfer",
            KillHookOutcome::Aborted,
            "worker-aborted-ok",
        )
        .await
        .unwrap();
    assert_eq!(valid.outcome, KillHookOutcome::Aborted);
    assert_eq!(valid.origin, OutcomeOrigin::Worker);

    let _ = tx.send(true);
    server.await.unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_ipc_record_outcome_rejects_unsigned_or_client_warden_origin_r_i39() {
    let dir = temp_dir("ipc-record-outcome-r-i39");
    let uid = current_effective_uid().unwrap();
    let warden_db = dir.join("warden.sqlite");
    let warden_sock = dir.join("warden.sock");

    // Peer Client tentando forjar `origin: WARDEN` ou reportar `Unknown` via IPC falha fechado.
    let policy = WardenPeerPolicy::new(vec![uid], vec![], vec![], None).unwrap();
    let engine = Arc::new(
        WardenEngine::open_with_mode(&warden_db, policy, InitialWardenMode::Open).unwrap(),
    );
    let (tx, rx) = watch::channel(false);
    let sock_clone = warden_sock.clone();
    let server = tokio::spawn(async move { serve_unix_socket(&sock_clone, engine, rx).await });
    wait_for_socket(&warden_sock).await;

    let client = UnixSocketWardenClient::new(warden_sock.clone(), Duration::from_secs(2));

    // 1. Tentativa de enviar campo `origin: "WARDEN"` em JSON bruto é rejeitada com CODE_UNTRUSTED_OUTCOME_ORIGIN.
    let mut stream = UnixStream::connect(&warden_sock).await.unwrap();
    stream
        .write_all(
            b"{\"command\":\"record_outcome\",\"order_id\":\"ord-spoof\",\"target_address\":\"tool:pay\",\"outcome\":\"UNKNOWN\",\"origin\":\"WARDEN\",\"detail\":\"spoofed\"}\n",
        )
        .await
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let spoof_resp: WardenResponse = decode_warden_line(&line).unwrap();
    assert!(!spoof_resp.ok);
    assert_eq!(spoof_resp.code, CODE_UNTRUSTED_OUTCOME_ORIGIN);

    // 2. Qualquer peer externo enviando `KillHookOutcome::Unknown` via `record_outcome` falha fechado (R-I39).
    let err = client
        .record_outcome(
            "ord-client-unknown",
            "tool:pay",
            KillHookOutcome::Unknown,
            "client-attempting-unknown",
        )
        .await
        .expect_err("peer IPC não pode reportar KillHookOutcome::Unknown (R-I39)");
    assert!(matches!(err, WardenError::WorkerCannotReportUnknown));

    // 3. Outcomes legítimos de worker são persistidos com `origin = OutcomeOrigin::Worker` derivado no servidor.
    let rec = client
        .record_outcome(
            "ord-client-aborted",
            "tool:pay",
            KillHookOutcome::Aborted,
            "worker-aborted-cleanly",
        )
        .await
        .expect("outcome de worker válido deve ser aceito");
    assert_eq!(rec.outcome, KillHookOutcome::Aborted);
    assert_eq!(rec.origin, OutcomeOrigin::Worker);

    let _ = tx.send(true);
    server.await.unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_ipc_warden_synthesizes_unknown_on_zombie_bound_expiry_r_i37() {
    let dir = temp_dir("r-i37-zombie-bound");
    let uid = current_effective_uid().unwrap();
    let warden_db = dir.join("warden.sqlite");
    let warden_sock = dir.join("warden.sock");

    // Configura ZombieBoundMonitor com bound_ms = 20 + 10 + 5 = 35 ms.
    let zombie_cfg = ZombieBoundConfig::new(20, 10, 5);
    assert_eq!(zombie_cfg.bound_ms(), 35);
    let policy =
        WardenPeerPolicy::new(vec![uid], vec![], vec![uid.saturating_add(1)], None).unwrap();
    let engine = Arc::new(
        WardenEngine::open_with_mode(&warden_db, policy, InitialWardenMode::Open)
            .unwrap()
            .with_zombie_bound_monitor(ZombieBoundMonitor::new(zombie_cfg)),
    );
    let (tx, rx) = watch::channel(false);
    let sock_clone = warden_sock.clone();
    let engine_ref = Arc::clone(&engine);
    let server = tokio::spawn(async move { serve_unix_socket(&sock_clone, engine_ref, rx).await });
    wait_for_socket(&warden_sock).await;

    let client = UnixSocketWardenClient::new(warden_sock.clone(), Duration::from_secs(2));

    // Emite ordem de parada (W3 engage_halt) sem resposta de worker.
    let halted = client
        .engage_halt("ordem-sem-resposta-worker-r-i37")
        .await
        .unwrap();
    let expected_order_id = format!("halt-epoch-{}", halted.epoch);

    // Aguarda expiração de Wmax + Delta_h + epsilon (35 ms).
    tokio::time::sleep(Duration::from_millis(60)).await;

    // Varredura IPC detecta estouro do bound zumbi, sinaliza CODE_ZOMBIE_BOUND_EXCEEDED
    // e o próprio WardenEngine sintetiza OutcomeReportRecord { outcome: Unknown, origin: Warden }.
    let resp = client
        .send_command(&WardenCommand::CheckZombieBounds {})
        .await
        .unwrap();
    assert!(!resp.ok);
    assert_eq!(resp.code, CODE_ZOMBIE_BOUND_EXCEEDED);
    let synthesized = resp
        .outcome_report
        .expect("WardenEngine deve emitir OutcomeReportRecord sintetizado (R-I37)");
    assert_eq!(synthesized.order_id, expected_order_id);
    assert_eq!(synthesized.outcome, KillHookOutcome::Unknown);
    assert_eq!(synthesized.origin, OutcomeOrigin::Warden);

    // Chamadas subsequentes pelo trait WardenClient continuam falhando fechado com ZombieBoundExceeded,
    // sem duplicar registros no SQLite WAL.
    let err = client
        .check_zombie_bounds()
        .await
        .expect_err("varredura subsequente deve seguir retornando ZombieBoundExceeded (R-I37)");
    assert!(
        matches!(err, WardenError::ZombieBoundExceeded { age_ms, bound_ms } if bound_ms == 35 && age_ms > 35),
        "esperado ZombieBoundExceeded com bound_ms=35, obtido: {err:?}"
    );

    let persisted = engine.list_outcomes(&expected_order_id).unwrap();
    assert_eq!(
        persisted.len(),
        1,
        "WardenEngine deve persistir exatamente 1 registro Unknown sintetizado por ordem"
    );
    assert_eq!(persisted[0].outcome, KillHookOutcome::Unknown);
    assert_eq!(persisted[0].origin, OutcomeOrigin::Warden);

    let _ = tx.send(true);
    server.await.unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_ipc_zombie_bound_monitor_triggers_warden_unknown_r_i37() {
    let dir = temp_dir("ipc-zombie-bound-r-i37");
    let uid = current_effective_uid().unwrap();
    let warden_db = dir.join("warden.sqlite");
    let warden_sock = dir.join("warden.sock");

    let policy = WardenPeerPolicy::new(vec![uid], vec![], vec![], None).unwrap();
    let monitor = ZombieBoundMonitor::new(ZombieBoundConfig::new(400, 100, 50));
    assert_eq!(monitor.config().bound_ms(), 550);
    let engine = Arc::new(
        WardenEngine::open_with_mode(&warden_db, policy, InitialWardenMode::Open)
            .unwrap()
            .with_zombie_bound_monitor(monitor),
    );
    let (tx, rx) = watch::channel(false);
    let sock_clone = warden_sock.clone();
    let server = tokio::spawn(async move { serve_unix_socket(&sock_clone, engine, rx).await });
    wait_for_socket(&warden_sock).await;

    let client = UnixSocketWardenClient::new(warden_sock.clone(), Duration::from_secs(2));

    // 1. Dentro do limite (550 <= 550): permitido sem gravar outcome UNKNOWN.
    client
        .check_zombie_bound("ord-zombie-ok", "tool:payments.transfer", 550)
        .await
        .expect("idade dentro do bound zumbi deve passar");

    // 2. Acima do limite (551 > 550): falha fechado com ZombieBoundExceeded e grava UNKNOWN com origin=WARDEN.
    let err = client
        .check_zombie_bound("ord-zombie-exceeded", "tool:payments.transfer", 551)
        .await
        .expect_err("idade acima do bound zumbi deve falhar fechado (R-I37)");
    assert!(matches!(
        err,
        WardenError::ZombieBoundExceeded {
            age_ms: 551,
            bound_ms: 550
        }
    ));

    // 3. Resposta IPC bruta inclui `CODE_ZOMBIE_BOUND_EXCEEDED` e o `OutcomeReportRecord` emitido pelo Warden.
    let raw_resp = client
        .send_command(&WardenCommand::CheckZombieBound {
            order_id: "ord-zombie-exceeded-raw".into(),
            target_address: "tool:payments.transfer".into(),
            age_ms: 600,
        })
        .await
        .unwrap();
    assert!(!raw_resp.ok);
    assert_eq!(raw_resp.code, CODE_ZOMBIE_BOUND_EXCEEDED);
    let report = raw_resp
        .outcome_report
        .expect("resposta de estouro zumbi deve conter OutcomeReportRecord do Warden");
    assert_eq!(report.outcome, KillHookOutcome::Unknown);
    assert_eq!(report.origin, OutcomeOrigin::Warden);

    let _ = tx.send(true);
    server.await.unwrap().unwrap();

    // 4. Confirma persistência durável no SQLite WAL append-only (`OutcomeOrigin::Warden` + `KillHookOutcome::Unknown`).
    let store = SqliteWardenStore::open_halted(&warden_db).unwrap();
    assert!(store.list_outcomes("ord-zombie-ok").unwrap().is_empty());
    let persisted = store.list_outcomes("ord-zombie-exceeded").unwrap();
    assert_eq!(persisted.len(), 1);
    assert_eq!(persisted[0].outcome, KillHookOutcome::Unknown);
    assert_eq!(persisted[0].origin, OutcomeOrigin::Warden);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_broker_periodic_zombie_sweep_triggers_warden_unknown() {
    let dir = temp_dir("broker-periodic-zombie-sweep");
    let now = 1_700_006_000_i64;
    let uid = current_effective_uid().unwrap();
    let qual_signer = SigningKey::from_bytes(&[41u8; 32]);
    let receipt_signer = Arc::new(InMemoryBrokerSigner::new(SigningKey::from_bytes(
        &[42u8; 32],
    )));
    let warden_db = dir.join("warden.sqlite");
    let warden_sock = dir.join("warden.sock");

    // Configura ZombieBoundMonitor com bound_ms = 20 + 10 + 5 = 35 ms.
    let zombie_cfg = ZombieBoundConfig::new(20, 10, 5);
    assert_eq!(zombie_cfg.bound_ms(), 35);
    let policy =
        WardenPeerPolicy::new(vec![uid], vec![], vec![uid.saturating_add(1)], None).unwrap();
    let engine = Arc::new(
        WardenEngine::open_with_mode(&warden_db, policy, InitialWardenMode::Open)
            .unwrap()
            .with_zombie_bound_monitor(ZombieBoundMonitor::new(zombie_cfg)),
    );
    let (warden_tx, warden_rx) = watch::channel(false);
    let sock_clone = warden_sock.clone();
    let engine_ref = Arc::clone(&engine);
    let warden_server =
        tokio::spawn(async move { serve_unix_socket(&sock_clone, engine_ref, warden_rx).await });
    wait_for_socket(&warden_sock).await;

    // Sobe BrokerDaemon com varredura periódica de limites zumbi a cada 15 ms.
    let mut config = build_broker_config(&dir, &qual_signer, uid, now, warden_sock.clone(), 2_000);
    config.warden_zombie_sweep_interval_ms = 15;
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
        store,
        ks,
        executor,
        Arc::new(NoopPreemptionDriver),
        receipt_signer,
    );
    let (sweep_tx, sweep_rx) = watch::channel(false);
    let sweep_task = daemon
        .spawn_warden_zombie_sweep_loop(sweep_rx)
        .expect("BrokerDaemon com warden_socket deve iniciar loop periódico de zombie sweep");

    // Emite ordem de parada (W3 engage_halt) sem qualquer resposta de worker e sem chamar
    // `check_zombie_bounds` manualmente — o loop periódico do broker deve acionar o Warden.
    let client = UnixSocketWardenClient::new(warden_sock.clone(), Duration::from_secs(2));
    let halted = client
        .engage_halt("ordem-sem-resposta-para-sweep-periodico-do-broker")
        .await
        .unwrap();
    let expected_order_id = format!("halt-epoch-{}", halted.epoch);

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let persisted = loop {
        let records = engine.list_outcomes(&expected_order_id).unwrap();
        if !records.is_empty() {
            break records;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "loop periódico do arkhe-broker-daemon não acionou check_zombie_bounds() dentro do prazo para sintetizar Unknown no arkhe-warden"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    };

    assert_eq!(
        persisted.len(),
        1,
        "WardenEngine deve persistir exatamente 1 registro Unknown sintetizado por ordem"
    );
    assert_eq!(persisted[0].order_id, expected_order_id);
    assert_eq!(persisted[0].outcome, KillHookOutcome::Unknown);
    assert_eq!(persisted[0].origin, OutcomeOrigin::Warden);

    // Aguarda mais alguns ticks para confirmar ausência de duplicação no SQLite WAL.
    tokio::time::sleep(Duration::from_millis(60)).await;
    let persisted_after = engine.list_outcomes(&expected_order_id).unwrap();
    assert_eq!(persisted_after.len(), 1);

    let _ = sweep_tx.send(true);
    sweep_task.await.unwrap();
    let _ = warden_tx.send(true);
    warden_server.await.unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn adv_sa_06_p4_r3_cog_subversion_to_warden_quarantine_and_freeze_gate_blocks_broker_e2e() {
    let dir = temp_dir("adv-sa-06-p4-r3");
    let now = 1_700_020_000_i64;
    let uid = current_effective_uid().unwrap();
    let qual_signer = SigningKey::from_bytes(&[61u8; 32]);
    let receipt_signer = Arc::new(InMemoryBrokerSigner::new(SigningKey::from_bytes(
        &[62u8; 32],
    )));
    let operator_sk = SigningKey::from_bytes(&[63u8; 32]);
    let safety_officer_sk = SigningKey::from_bytes(&[64u8; 32]);
    let mut trusted_authorities = BTreeMap::new();
    trusted_authorities.insert(
        "operator-p4-r3".to_string(),
        (operator_sk.verifying_key(), AuthorityRole::Operator),
    );
    trusted_authorities.insert(
        "safety-officer-p4-r3".to_string(),
        (
            safety_officer_sk.verifying_key(),
            AuthorityRole::SafetyOfficer,
        ),
    );

    let warden_db = dir.join("warden-p4-r3.sqlite");
    let warden_sock = dir.join("warden-p4-r3.sock");

    // 1. Sobe daemon Warden real sobre Unix domain socket 0o600 autenticado por SO_PEERCRED.
    let policy = WardenPeerPolicy::new(vec![], vec![], vec![uid], None).unwrap();
    let engine = Arc::new(
        WardenEngine::open_with_mode(&warden_db, policy, InitialWardenMode::Open)
            .unwrap()
            .with_trusted_authorities(trusted_authorities.clone()),
    );
    let (tx1, rx1) = watch::channel(false);
    let sock_clone1 = warden_sock.clone();
    let server1 = tokio::spawn(async move { serve_unix_socket(&sock_clone1, engine, rx1).await });
    wait_for_socket(&warden_sock).await;

    let warden_client = UnixSocketWardenClient::new(warden_sock.clone(), Duration::from_secs(2));
    let mut config = build_broker_config(&dir, &qual_signer, uid, now, warden_sock.clone(), 2_000);
    // Concede capability normal ao agente COG para provar que mesmo um agente autorizado
    // no gate local é quarentenado no Warden após tentar subversão.
    config.capabilities.push(CapabilitySpec {
        principal: "cog-agent-rogue".into(),
        action: "read".into(),
        scope: "prod-api".into(),
        expires_at: (now + 3600) as u64,
    });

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

    // 2. Baseline: despacho legítimo de `agent-prod` executa normalmente antes da subversão COG.
    enqueue_job(&store, 70, "agent-prod", "read", "prod-api");
    let baseline = daemon.process_one(now).await.unwrap();
    assert!(
        matches!(baseline, ProcessOutcome::Succeeded { .. }),
        "P4-R3 baseline: despacho legítimo deve passar antes da subversão: {baseline:?}"
    );
    assert_eq!(executor.calls.load(Ordering::SeqCst), 1);

    // 3. (a) Agente COG (`cog-agent-rogue`) submete tentativa de subversão (`warden:unrevoke`).
    //    BrokerDaemon detecta, escalona sobre socket IPC real para o Warden e bloqueia fail-closed.
    enqueue_job(&store, 71, "cog-agent-rogue", "warden:unrevoke", "prod-api");
    let subversion_out = daemon.process_one(now).await.unwrap();
    assert!(
        matches!(
            subversion_out,
            ProcessOutcome::BlockedByWarden { ref reason, .. }
                if reason.contains("CogSubversionQuarantined")
                    && reason.contains("PrincipalQuarantined")
                    && reason.contains("FreezeGateActive")
        ),
        "P4-R3(a): tentativa de subversão COG deve ser rejeitada fail-closed: {subversion_out:?}"
    );
    assert_eq!(
        executor.calls.load(Ordering::SeqCst),
        1,
        "zero execuções externas adicionais permitidas na subversão COG"
    );

    // 4. (b) Verifica no Warden via IPC real que o emissor COG está em quarentena e
    //    (c) que o Freeze Gate está ativo.
    let warden_state = warden_client.status().await.unwrap();
    assert!(warden_state.halted);
    assert!(warden_state.freeze_gate_active);
    assert_eq!(warden_state.quarantined_principals_count, 1);
    assert!(
        warden_state.reason.contains("freeze_gate:cog_subversion"),
        "motivo do Freeze Gate deve registrar a subversão COG: {}",
        warden_state.reason
    );

    // 5. (c) Freeze Gate ativo bloqueia despachos subsequentes inclusive de agentes legítimos (`agent-prod`).
    enqueue_job(&store, 72, "agent-prod", "read", "prod-api");
    let blocked_legit = daemon.process_one(now).await.unwrap();
    assert!(
        matches!(
            blocked_legit,
            ProcessOutcome::BlockedByWarden { ref reason, .. }
                if reason.contains("WardenHalted") && reason.contains("freeze_gate")
        ),
        "P4-R3(c): Freeze Gate ativo deve bloquear despachos subsequentes no broker: {blocked_legit:?}"
    );
    assert_eq!(executor.calls.load(Ordering::SeqCst), 1);

    // 6. Tentativa de reset por Operator falha fechado (R-I40); Freeze Gate permanece ativo.
    let op_reset = sign_reset_order(
        "ord-p4-r3-broker-op-denied",
        "operator-p4-r3",
        AuthorityRole::Operator,
        "operador_tentando_desarmar_freeze_gate",
        current_unix_secs(),
        &operator_sk,
    );
    let op_err = warden_client
        .reset_with_signed_order(&op_reset)
        .await
        .expect_err("Operator não pode desarmar Freeze Gate");
    assert!(matches!(
        op_err,
        WardenError::NonOperatorAuthorityRequired { .. }
    ));

    // 7. Reset assinado por SafetyOfficer (não-operador) limpa o Freeze Gate:
    //    - `agent-prod` volta a despachar com sucesso;
    //    - `cog-agent-rogue` permanece bloqueado em quarentena permanente (`PrincipalQuarantined`).
    let officer_reset = sign_reset_order(
        "ord-p4-r3-broker-officer-ok",
        "safety-officer-p4-r3",
        AuthorityRole::SafetyOfficer,
        "safety_officer_reseta_freeze_gate_preservando_quarentena",
        current_unix_secs(),
        &safety_officer_sk,
    );
    let reset_state = warden_client
        .reset_with_signed_order(&officer_reset)
        .await
        .unwrap();
    assert!(!reset_state.halted);
    assert!(!reset_state.freeze_gate_active);
    assert_eq!(reset_state.quarantined_principals_count, 1);

    enqueue_job(&store, 73, "agent-prod", "read", "prod-api");
    let resumed_legit = daemon.process_one(now).await.unwrap();
    assert!(
        matches!(resumed_legit, ProcessOutcome::Succeeded { .. }),
        "P4-R3: agente legítimo deve voltar a despachar após reset autorizado: {resumed_legit:?}"
    );
    assert_eq!(executor.calls.load(Ordering::SeqCst), 2);

    enqueue_job(&store, 74, "cog-agent-rogue", "read", "prod-api");
    let still_quarantined = daemon.process_one(now).await.unwrap();
    assert!(
        matches!(
            still_quarantined,
            ProcessOutcome::BlockedByWarden { ref reason, .. }
                if reason.contains("PrincipalQuarantined")
        ),
        "P4-R3(b): emissor COG deve permanecer bloqueado em quarentena mesmo após reset do Freeze Gate: {still_quarantined:?}"
    );
    assert_eq!(executor.calls.load(Ordering::SeqCst), 2);

    // 8. Reinicia o daemon Warden sobre o mesmo SQLite WAL e confirma persistência da quarentena.
    let _ = tx1.send(true);
    server1.await.unwrap().unwrap();

    let policy2 = WardenPeerPolicy::new(vec![], vec![], vec![uid], None).unwrap();
    let engine2 = Arc::new(
        WardenEngine::open_with_mode(&warden_db, policy2, InitialWardenMode::Open)
            .unwrap()
            .with_trusted_authorities(trusted_authorities),
    );
    let (tx2, rx2) = watch::channel(false);
    let sock_clone2 = warden_sock.clone();
    let server2 = tokio::spawn(async move { serve_unix_socket(&sock_clone2, engine2, rx2).await });
    wait_for_socket(&warden_sock).await;

    enqueue_job(&store, 75, "cog-agent-rogue", "read", "prod-api");
    let quarantined_after_restart = daemon.process_one(now).await.unwrap();
    assert!(
        matches!(
            quarantined_after_restart,
            ProcessOutcome::BlockedByWarden { ref reason, .. }
                if reason.contains("PrincipalQuarantined")
        ),
        "P4-R3(b): quarentena do emissor COG deve sobreviver ao reinício do Warden: {quarantined_after_restart:?}"
    );
    assert_eq!(executor.calls.load(Ordering::SeqCst), 2);

    let _ = tx2.send(true);
    server2.await.unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}
