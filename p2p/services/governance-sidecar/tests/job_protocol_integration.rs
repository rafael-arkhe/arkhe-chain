//! Suíte de testes de integração positivos e negativos do núcleo **`ARKHE-JOB-PROTOCOL-v0.1`**
//! acoplado ao `governance-sidecar` e ao `arkhe-warden` (SQLite WAL `revoked_grants` e IPC Unix
//! `SO_PEERCRED`).
//!
//! Cobre os invariantes `I-09`, `I-10`, `I-12`, `I-15` e critérios `P2P-AC19`, `P2P-AC20`,
//! `P2P-AC21`, `P2P-AC27`, incluindo a semântica estrita **`ACK != STOPPED`**.

use arkhe_core::{
    hash_blake3, CallToken, Digest32, HaltState, JobDescriptor, JobProtocolError, JobReceipt,
    JobState, StopConfirmation, WorkerTerminationProof,
};
use arkhe_warden::{
    current_effective_uid, serve_unix_socket, InitialWardenMode, SqliteWardenStore, WardenEngine,
    WardenPeerPolicy,
};
use ed25519_dalek::SigningKey;
use governance_sidecar::{
    build_sidecar_job_engine, AllowlistAddressChecker, BoxedWardenGate, Ed25519JobProtocolCrypto,
    GovernanceConfig, GovernanceEngine, IpcRequest, IpcResponse, JobStopConfirmationInput,
    SidecarIpcClient, SidecarJobProtocolEngine, SidecarServer, SqliteWardenJobGate,
    WardenIpcJobGate,
};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const BASE_NOW: u64 = 1_800_000_000;
static UNIQUE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_test_dir(label: &str) -> PathBuf {
    let seq = UNIQUE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "arkhe-job-proto-{label}-{}-{}-{seq}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn deterministic_key(seed: u64) -> SigningKey {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    SigningKey::from_bytes(&bytes)
}

fn sample_descriptor(job_id: &str, provider_did: &str, provider_address: &str) -> JobDescriptor {
    JobDescriptor {
        job_id: job_id.to_owned(),
        requester_did: "did:arkhe:requester-01".to_owned(),
        provider_did: provider_did.to_owned(),
        provider_address: provider_address.to_owned(),
        scope_digest: hash_blake3(format!("scope:{job_id}").as_bytes()),
        lease_ttl_secs: 120,
    }
}

fn build_sqlite_harness(
    label: &str,
    initial_mode: InitialWardenMode,
) -> (
    PathBuf,
    PathBuf,
    Arc<Mutex<SqliteWardenStore>>,
    SidecarJobProtocolEngine<SqliteWardenJobGate>,
    SigningKey,
) {
    let dir = unique_test_dir(label);
    let db_path = dir.join("warden.sqlite");
    let store = Arc::new(Mutex::new(
        SqliteWardenStore::open_with_mode(&db_path, initial_mode)
            .expect("abrir SqliteWardenStore WAL"),
    ));
    let warden_gate = SqliteWardenJobGate::new(Arc::clone(&store), "governance-sidecar:test");

    let provider_key = deterministic_key(42);
    let issuer_key = deterministic_key(7);

    let mut checker = AllowlistAddressChecker::new();
    checker.allow_provider("did:arkhe:provider-01", "/ip4/10.20.0.10/tcp/4001");

    let mut provider_keys = BTreeMap::new();
    provider_keys.insert(
        "did:arkhe:provider-01".to_owned(),
        provider_key.verifying_key(),
    );
    let crypto = Ed25519JobProtocolCrypto::new("sidecar-issuer-01", issuer_key, provider_keys);
    let engine = build_sidecar_job_engine(checker, warden_gate, crypto);

    (dir, db_path, store, engine, provider_key)
}

#[test]
fn pos_full_lifecycle_discover_to_settled_with_warden_wal() {
    let (dir, _db_path, _store, mut engine, provider_key) =
        build_sqlite_harness("pos-lifecycle", InitialWardenMode::Open);

    let desc = sample_descriptor(
        "job-pos-001",
        "did:arkhe:provider-01",
        "/ip4/10.20.0.10/tcp/4001",
    );
    assert_eq!(
        engine.discover(desc.clone()).unwrap().state,
        JobState::Discover
    );
    assert_eq!(
        engine.negotiate(&desc.job_id).unwrap().state,
        JobState::Negotiate
    );

    let ev = engine.check_address(&desc.job_id, BASE_NOW).unwrap();
    assert_eq!(ev.provider_did, desc.provider_did);
    assert_eq!(
        engine.job(&desc.job_id).unwrap().state,
        JobState::CheckAddress
    );

    let token = engine
        .issue_call_token(&desc.job_id, "nonce-pos-001", BASE_NOW + 1)
        .unwrap();
    assert_eq!(engine.job(&desc.job_id).unwrap().state, JobState::CallToken);

    let dispatched = engine.dispatch(&desc.job_id, &token, BASE_NOW + 2).unwrap();
    assert_eq!(dispatched.state, JobState::Dispatch);

    let receipt = Ed25519JobProtocolCrypto::sign_receipt(
        JobReceipt {
            receipt_id: "rcpt-pos-001".to_owned(),
            job_id: desc.job_id.clone(),
            token_id: token.token_id.clone(),
            provider_did: desc.provider_did.clone(),
            scope_digest: desc.scope_digest,
            result_digest: hash_blake3(b"resultado-deterministico-ok"),
            issued_at: BASE_NOW + 10,
            provider_signature_hex: String::new(),
        },
        &provider_key,
    );

    let settled = engine
        .verify_receipt_and_settle(&desc.job_id, receipt, BASE_NOW + 12)
        .unwrap();
    assert_eq!(settled.state, JobState::Settled);
    assert!(!engine.is_provider_quarantined(&desc.provider_did));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pos_halt_ack_then_signed_termination_and_lease_expiry_reach_stopped() {
    let (dir, db_path, _store, mut engine, provider_key) =
        build_sqlite_harness("pos-stopped", InitialWardenMode::Open);

    // Job A: HALT_REQUESTED -> HALT_ACK -> STOPPED via WorkerTerminationProof assinada.
    let desc_a = sample_descriptor(
        "job-stop-proof",
        "did:arkhe:provider-01",
        "/ip4/10.20.0.10/tcp/4001",
    );
    engine.discover(desc_a.clone()).unwrap();
    engine.negotiate(&desc_a.job_id).unwrap();
    engine.check_address(&desc_a.job_id, BASE_NOW).unwrap();
    let tok_a = engine
        .issue_call_token(&desc_a.job_id, "nonce-stop-a", BASE_NOW + 1)
        .unwrap();
    engine
        .dispatch(&desc_a.job_id, &tok_a, BASE_NOW + 2)
        .unwrap();

    engine
        .request_halt(&desc_a.job_id, "operador solicitou parada", BASE_NOW + 3)
        .unwrap();
    engine
        .record_halt_ack(&desc_a.job_id, &desc_a.provider_did, BASE_NOW + 4)
        .unwrap();
    assert!(!engine.job(&desc_a.job_id).unwrap().is_stopped());

    let proof = Ed25519JobProtocolCrypto::sign_termination_proof(
        WorkerTerminationProof {
            job_id: desc_a.job_id.clone(),
            token_id: tok_a.token_id.clone(),
            worker_did: desc_a.provider_did.clone(),
            terminated_at: BASE_NOW + 5,
            signature_hex: String::new(),
        },
        &provider_key,
    );
    let stopped_a = engine
        .confirm_stopped_with_worker_proof(&desc_a.job_id, proof, BASE_NOW + 6)
        .unwrap();
    assert!(stopped_a.is_stopped());
    assert!(matches!(
        stopped_a.halt_state,
        HaltState::Stopped {
            confirmation: StopConfirmation::SignedWorkerTermination(_),
            ..
        }
    ));

    // Reabre o SQLite WAL independentemente para confirmar durabilidade em revoked_grants.
    let reopened = SqliteWardenStore::open_with_mode(&db_path, InitialWardenMode::Open).unwrap();
    assert!(reopened.is_grant_revoked(&tok_a.token_id).unwrap());

    // Job B: HALT_REQUESTED -> HALT_ACK -> STOPPED via expiração de lease + isolamento confirmado.
    let desc_b = sample_descriptor(
        "job-stop-lease",
        "did:arkhe:provider-01",
        "/ip4/10.20.0.10/tcp/4001",
    );
    engine.discover(desc_b.clone()).unwrap();
    engine.negotiate(&desc_b.job_id).unwrap();
    engine.check_address(&desc_b.job_id, BASE_NOW).unwrap();
    let tok_b = engine
        .issue_call_token(&desc_b.job_id, "nonce-stop-b", BASE_NOW + 10)
        .unwrap();
    engine
        .dispatch(&desc_b.job_id, &tok_b, BASE_NOW + 11)
        .unwrap();
    engine
        .request_halt(&desc_b.job_id, "timeout de parada", BASE_NOW + 12)
        .unwrap();
    engine
        .record_halt_ack(&desc_b.job_id, &desc_b.provider_did, BASE_NOW + 13)
        .unwrap();

    // Antes do vencimento do lease deve falhar fechado.
    let early_err = engine
        .confirm_stopped_with_lease_expiry(
            &desc_b.job_id,
            hash_blake3(b"isolamento-cgroups-ok"),
            tok_b.expires_at - 1,
        )
        .expect_err("lease ainda ativo não pode transicionar para STOPPED");
    assert!(matches!(
        early_err,
        JobProtocolError::StopConfirmationRejected { .. }
    ));
    assert!(!engine.job(&desc_b.job_id).unwrap().is_stopped());

    // Após expiração do lease + evidência de isolamento não-nula, atinge STOPPED.
    let stopped_b = engine
        .confirm_stopped_with_lease_expiry(
            &desc_b.job_id,
            hash_blake3(b"isolamento-cgroups-ok"),
            tok_b.expires_at,
        )
        .unwrap();
    assert!(stopped_b.is_stopped());

    let _ = std::fs::remove_dir_all(&dir);
}

/// **Teste negativo obrigatório 1 (`I-09`, `P2P-AC19..AC20`):**
/// Tentar pular `CHECK_ADDRESS`, despachar sem `call_token` válido ou fazer replay de `call_token`
/// deve falhar fechado.
#[test]
fn neg_p5_dispatch_without_valid_call_token_or_check_address_must_reject() {
    let (dir, _db_path, _store, mut engine, _provider_key) =
        build_sqlite_harness("neg-p5-dispatch", InitialWardenMode::Open);

    // 1) Tentar emitir call_token ou despachar pulando CHECK_ADDRESS deve falhar fechado.
    let desc_skip = sample_descriptor(
        "job-skip-check-addr",
        "did:arkhe:provider-01",
        "/ip4/10.20.0.10/tcp/4001",
    );
    engine.discover(desc_skip.clone()).unwrap();
    engine.negotiate(&desc_skip.job_id).unwrap();

    let err_skip_token = engine
        .issue_call_token(&desc_skip.job_id, "nonce-skip-1", BASE_NOW)
        .expect_err("pular CHECK_ADDRESS em issue_call_token deve falhar fechado");
    assert!(matches!(
        err_skip_token,
        JobProtocolError::MissingAddressCheck { .. }
    ));

    let forged_token = CallToken {
        token_id: "ctok-forged-000".to_owned(),
        job_id: desc_skip.job_id.clone(),
        provider_did: desc_skip.provider_did.clone(),
        scope_digest: desc_skip.scope_digest,
        nonce: "nonce-forged".to_owned(),
        issued_at: BASE_NOW,
        expires_at: BASE_NOW + 120,
        issuer_id: "sidecar-issuer-01".to_owned(),
        issuer_signature_hex: "00".repeat(64),
    };
    let err_skip_dispatch = engine
        .dispatch(&desc_skip.job_id, &forged_token, BASE_NOW + 1)
        .expect_err("pular CHECK_ADDRESS em dispatch deve falhar fechado");
    assert!(matches!(
        err_skip_dispatch,
        JobProtocolError::MissingAddressCheck { .. }
    ));
    assert_eq!(
        engine.job(&desc_skip.job_id).unwrap().state,
        JobState::Negotiate
    );

    // 2) CHECK_ADDRESS falho (provedor/endereço não autorizado) não avança.
    let desc_bad_addr = sample_descriptor(
        "job-bad-addr",
        "did:arkhe:provider-01",
        "/ip4/198.51.100.99/tcp/9999",
    );
    engine.discover(desc_bad_addr.clone()).unwrap();
    engine.negotiate(&desc_bad_addr.job_id).unwrap();
    let err_bad_addr = engine
        .check_address(&desc_bad_addr.job_id, BASE_NOW)
        .expect_err("endereço não autorizado deve falhar fechado");
    assert!(matches!(
        err_bad_addr,
        JobProtocolError::AddressCheckRejected { .. }
    ));

    // 3) Token adulterado em dispatch deve ser rejeitado; replay de token já consumido deve falhar.
    engine.check_address(&desc_skip.job_id, BASE_NOW).unwrap();
    let valid_token = engine
        .issue_call_token(&desc_skip.job_id, "nonce-valid-1", BASE_NOW + 1)
        .unwrap();

    let mut tampered_token = valid_token.clone();
    tampered_token.scope_digest = hash_blake3(b"escopo-adulterado");
    let err_tampered = engine
        .dispatch(&desc_skip.job_id, &tampered_token, BASE_NOW + 2)
        .expect_err("call_token adulterado deve falhar fechado");
    assert!(matches!(
        err_tampered,
        JobProtocolError::InvalidCallToken { .. }
    ));

    // Despacho legítimo consome o token de uso único.
    engine
        .dispatch(&desc_skip.job_id, &valid_token, BASE_NOW + 2)
        .unwrap();

    // Replay do mesmo call_token deve ser rejeitado imediatamente (uso único).
    let err_replay = engine
        .dispatch(&desc_skip.job_id, &valid_token, BASE_NOW + 3)
        .expect_err("replay de call_token já consumido deve falhar fechado");
    assert!(matches!(
        err_replay,
        JobProtocolError::CallTokenReplay { .. }
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

/// **Teste negativo obrigatório 2 (`I-10`, `P2P-AC21`):**
/// Recibo forjado, fora de lease ou repetido (replay) deve rejeitar liquidação e mover o
/// provedor para `QUARANTINE`, bloqueando novos jobs desse provedor.
#[test]
fn neg_p5_forged_or_replayed_job_receipt_must_quarantine_provider() {
    // Cenário A: recibo forjado (assinatura adulterada) -> QUARANTINE.
    {
        let (dir, _db_path, _store, mut engine, provider_key) =
            build_sqlite_harness("neg-p5-forged", InitialWardenMode::Open);
        let desc = sample_descriptor(
            "job-forged-rcpt",
            "did:arkhe:provider-01",
            "/ip4/10.20.0.10/tcp/4001",
        );
        engine.discover(desc.clone()).unwrap();
        engine.negotiate(&desc.job_id).unwrap();
        engine.check_address(&desc.job_id, BASE_NOW).unwrap();
        let token = engine
            .issue_call_token(&desc.job_id, "nonce-forged-1", BASE_NOW + 1)
            .unwrap();
        engine.dispatch(&desc.job_id, &token, BASE_NOW + 2).unwrap();

        let mut forged = Ed25519JobProtocolCrypto::sign_receipt(
            JobReceipt {
                receipt_id: "rcpt-forged-001".to_owned(),
                job_id: desc.job_id.clone(),
                token_id: token.token_id.clone(),
                provider_did: desc.provider_did.clone(),
                scope_digest: desc.scope_digest,
                result_digest: hash_blake3(b"resultado-original"),
                issued_at: BASE_NOW + 5,
                provider_signature_hex: String::new(),
            },
            &provider_key,
        );
        // Adultera o result_digest após a assinatura.
        forged.result_digest = hash_blake3(b"resultado-adulterado");

        let err = engine
            .verify_receipt_and_settle(&desc.job_id, forged, BASE_NOW + 6)
            .expect_err("recibo forjado deve falhar e quarentenar o provedor");
        assert!(matches!(
            err,
            JobProtocolError::ReceiptRejectedProviderQuarantined { .. }
        ));
        assert_eq!(
            engine.job(&desc.job_id).unwrap().state,
            JobState::Quarantine
        );
        assert!(engine.is_provider_quarantined(&desc.provider_did));

        // Novo job do provedor quarentenado deve ser bloqueado imediatamente.
        let desc2 = sample_descriptor(
            "job-after-quarantine",
            "did:arkhe:provider-01",
            "/ip4/10.20.0.10/tcp/4001",
        );
        let q_err = engine
            .discover(desc2)
            .expect_err("provedor em QUARANTINE não pode receber novos jobs");
        assert!(matches!(
            q_err,
            JobProtocolError::ProviderQuarantined { .. }
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    // Cenário B: recibo repetido (replay) após liquidação legítima -> QUARANTINE.
    {
        let (dir, _db_path, _store, mut engine, provider_key) =
            build_sqlite_harness("neg-p5-replay", InitialWardenMode::Open);
        let desc1 = sample_descriptor(
            "job-replay-1",
            "did:arkhe:provider-01",
            "/ip4/10.20.0.10/tcp/4001",
        );
        engine.discover(desc1.clone()).unwrap();
        engine.negotiate(&desc1.job_id).unwrap();
        engine.check_address(&desc1.job_id, BASE_NOW).unwrap();
        let tok1 = engine
            .issue_call_token(&desc1.job_id, "nonce-rep-1", BASE_NOW + 1)
            .unwrap();
        engine.dispatch(&desc1.job_id, &tok1, BASE_NOW + 2).unwrap();

        let valid_rcpt = Ed25519JobProtocolCrypto::sign_receipt(
            JobReceipt {
                receipt_id: "rcpt-unique-001".to_owned(),
                job_id: desc1.job_id.clone(),
                token_id: tok1.token_id.clone(),
                provider_did: desc1.provider_did.clone(),
                scope_digest: desc1.scope_digest,
                result_digest: hash_blake3(b"resultado-legitimo"),
                issued_at: BASE_NOW + 5,
                provider_signature_hex: String::new(),
            },
            &provider_key,
        );
        engine
            .verify_receipt_and_settle(&desc1.job_id, valid_rcpt.clone(), BASE_NOW + 6)
            .unwrap();

        // Replay do mesmo recibo deve rejeitar e quarentenar o provedor.
        let replay_err = engine
            .verify_receipt_and_settle(&desc1.job_id, valid_rcpt, BASE_NOW + 7)
            .expect_err("replay de recibo deve quarentenar o provedor");
        assert!(matches!(
            replay_err,
            JobProtocolError::ReceiptRejectedProviderQuarantined { .. }
        ));
        assert!(engine.is_provider_quarantined(&desc1.provider_did));

        let _ = std::fs::remove_dir_all(&dir);
    }

    // Cenário C: recibo fora da janela de lease -> QUARANTINE.
    {
        let (dir, _db_path, _store, mut engine, provider_key) =
            build_sqlite_harness("neg-p5-lease", InitialWardenMode::Open);
        let desc = sample_descriptor(
            "job-expired-rcpt",
            "did:arkhe:provider-01",
            "/ip4/10.20.0.10/tcp/4001",
        );
        engine.discover(desc.clone()).unwrap();
        engine.negotiate(&desc.job_id).unwrap();
        engine.check_address(&desc.job_id, BASE_NOW).unwrap();
        let tok = engine
            .issue_call_token(&desc.job_id, "nonce-exp-1", BASE_NOW + 1)
            .unwrap();
        engine.dispatch(&desc.job_id, &tok, BASE_NOW + 2).unwrap();

        let late_rcpt = Ed25519JobProtocolCrypto::sign_receipt(
            JobReceipt {
                receipt_id: "rcpt-late-001".to_owned(),
                job_id: desc.job_id.clone(),
                token_id: tok.token_id.clone(),
                provider_did: desc.provider_did.clone(),
                scope_digest: desc.scope_digest,
                result_digest: hash_blake3(b"resultado-tardio"),
                issued_at: tok.expires_at + 1,
                provider_signature_hex: String::new(),
            },
            &provider_key,
        );
        let err = engine
            .verify_receipt_and_settle(&desc.job_id, late_rcpt, tok.expires_at + 5)
            .expect_err("recibo fora do lease deve quarentenar o provedor");
        assert!(matches!(
            err,
            JobProtocolError::ReceiptRejectedProviderQuarantined { .. }
        ));
        assert!(engine.is_provider_quarantined(&desc.provider_did));

        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// **Teste negativo obrigatório 3 (`I-12`):**
/// Quando o `arkhe-warden` estiver indisponível (socket Unix inalcançável) ou `halted=1`,
/// toda emissão de `call_token` e despacho deve ser bloqueada imediatamente e o motor deve
/// entrar em estado `HALT`.
#[tokio::test]
async fn neg_p7_warden_unreachable_must_halt_and_reject_new_tokens() {
    // Parte A: socket Unix inalcançável (Warden fora do ar) via WardenIpcJobGate real.
    {
        let dir = unique_test_dir("neg-p7-unreachable");
        let missing_socket = dir.join("warden-offline.sock");

        let mut checker = AllowlistAddressChecker::new();
        checker.allow_provider("did:arkhe:provider-01", "/ip4/10.20.0.10/tcp/4001");
        let provider_key = deterministic_key(42);
        let mut provider_keys = BTreeMap::new();
        provider_keys.insert(
            "did:arkhe:provider-01".to_owned(),
            provider_key.verifying_key(),
        );
        let crypto =
            Ed25519JobProtocolCrypto::new("sidecar-issuer-01", deterministic_key(7), provider_keys);
        let warden_ipc = WardenIpcJobGate::new(&missing_socket, Duration::from_millis(500));
        let mut engine = build_sidecar_job_engine(checker, warden_ipc, crypto);

        let desc = sample_descriptor(
            "job-warden-offline",
            "did:arkhe:provider-01",
            "/ip4/10.20.0.10/tcp/4001",
        );
        engine.discover(desc.clone()).unwrap();
        engine.negotiate(&desc.job_id).unwrap();
        engine.check_address(&desc.job_id, BASE_NOW).unwrap();

        let err = engine
            .issue_call_token(&desc.job_id, "nonce-offline-1", BASE_NOW + 1)
            .expect_err("Warden indisponível deve bloquear emissão de call_token");
        assert!(matches!(err, JobProtocolError::WardenUnavailable { .. }));
        assert!(engine.is_global_halted());
        assert_eq!(engine.job(&desc.job_id).unwrap().state, JobState::Halt);

        // Qualquer tentativa subsequente de novo token permanece bloqueada pelo latch global.
        let desc2 = sample_descriptor(
            "job-warden-offline-2",
            "did:arkhe:provider-01",
            "/ip4/10.20.0.10/tcp/4001",
        );
        engine.discover(desc2.clone()).unwrap();
        engine.negotiate(&desc2.job_id).unwrap();
        engine.check_address(&desc2.job_id, BASE_NOW + 2).unwrap();
        let err2 = engine
            .issue_call_token(&desc2.job_id, "nonce-offline-2", BASE_NOW + 3)
            .expect_err("latch de halt deve continuar bloqueando novos tokens");
        assert!(matches!(err2, JobProtocolError::WardenHalted { .. }));

        let _ = std::fs::remove_dir_all(&dir);
    }

    // Parte B: daemon `arkhe-warden` real sobre socket Unix 0o600 com `halted=1` (SO_PEERCRED).
    {
        let dir = unique_test_dir("neg-p7-halted-ipc");
        let db_path = dir.join("warden-halted.sqlite");
        let sock_path = dir.join("warden-halted.sock");

        let uid = current_effective_uid().unwrap();
        let policy = WardenPeerPolicy::new(vec![uid], vec![], vec![], None).unwrap();
        let warden_engine = Arc::new(WardenEngine::open_halted(&db_path, policy).unwrap());

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let server_sock = sock_path.clone();
        let server_engine = Arc::clone(&warden_engine);
        let server_handle = tokio::spawn(async move {
            serve_unix_socket(&server_sock, server_engine, shutdown_rx)
                .await
                .unwrap();
        });

        // Aguarda socket ficar pronto.
        for _ in 0..50 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let mut checker = AllowlistAddressChecker::new();
        checker.allow_provider("did:arkhe:provider-01", "/ip4/10.20.0.10/tcp/4001");
        let provider_key = deterministic_key(42);
        let mut provider_keys = BTreeMap::new();
        provider_keys.insert(
            "did:arkhe:provider-01".to_owned(),
            provider_key.verifying_key(),
        );
        let crypto =
            Ed25519JobProtocolCrypto::new("sidecar-issuer-01", deterministic_key(7), provider_keys);
        let warden_ipc = WardenIpcJobGate::new(&sock_path, Duration::from_secs(2));
        let mut engine = build_sidecar_job_engine(checker, warden_ipc, crypto);

        let desc = sample_descriptor(
            "job-warden-halted-ipc",
            "did:arkhe:provider-01",
            "/ip4/10.20.0.10/tcp/4001",
        );
        engine.discover(desc.clone()).unwrap();
        engine.negotiate(&desc.job_id).unwrap();
        engine.check_address(&desc.job_id, BASE_NOW).unwrap();

        let err = tokio::task::spawn_blocking(move || {
            let res = engine.issue_call_token(&desc.job_id, "nonce-halted-ipc", BASE_NOW + 1);
            (
                res,
                engine.is_global_halted(),
                engine.job(&desc.job_id).unwrap().state,
            )
        })
        .await
        .unwrap();

        assert!(matches!(err.0, Err(JobProtocolError::WardenHalted { .. })));
        assert!(err.1);
        assert_eq!(err.2, JobState::Halt);

        let _ = shutdown_tx.send(true);
        let _ = server_handle.await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// **Teste negativo obrigatório 4 (`I-15`, `P2P-AC27`, `ACK != STOPPED`):**
/// Receber apenas `HALT_ACK` do worker **nunca** transiciona para `STOPPED`; a revogação do
/// `call_token` permanece persistida no WAL (`revoked_grants`) e qualquer resultado/liquidação
/// tardio com aquele `token_id` é rejeitado fail-closed.
#[test]
fn neg_p8_worker_ack_only_must_not_transition_to_stopped_and_late_output_rejected() {
    let (dir, db_path, _store, mut engine, provider_key) =
        build_sqlite_harness("neg-p8-ack-not-stopped", InitialWardenMode::Open);

    let desc = sample_descriptor(
        "job-ack-only",
        "did:arkhe:provider-01",
        "/ip4/10.20.0.10/tcp/4001",
    );
    engine.discover(desc.clone()).unwrap();
    engine.negotiate(&desc.job_id).unwrap();
    engine.check_address(&desc.job_id, BASE_NOW).unwrap();
    let token = engine
        .issue_call_token(&desc.job_id, "nonce-ack-only-1", BASE_NOW + 1)
        .unwrap();
    engine.dispatch(&desc.job_id, &token, BASE_NOW + 2).unwrap();

    // 1) Solicita parada -> HALT_REQUESTED + revogação persistida em SQLite WAL (revoked_grants).
    let requested = engine
        .request_halt(&desc.job_id, "kill-switch operacional", BASE_NOW + 3)
        .unwrap();
    assert_eq!(requested.state, JobState::Halt);
    assert!(matches!(
        requested.halt_state,
        HaltState::HaltRequested { .. }
    ));
    assert!(!requested.is_stopped());

    // Confirma persistência durável em revoked_grants reabrindo o arquivo SQLite WAL.
    let reopened = SqliteWardenStore::open_with_mode(&db_path, InitialWardenMode::Open).unwrap();
    assert!(
        reopened.is_grant_revoked(&token.token_id).unwrap(),
        "revogação do call_token deve estar persistida em revoked_grants (WAL)"
    );

    // 2) Worker envia apenas HALT_ACK -> NUNCA transiciona para STOPPED (ACK != STOPPED).
    let acked = engine
        .record_halt_ack(&desc.job_id, &desc.provider_did, BASE_NOW + 4)
        .unwrap();
    assert_eq!(acked.state, JobState::Halt);
    assert!(matches!(acked.halt_state, HaltState::HaltAck { .. }));
    assert!(
        !acked.is_stopped(),
        "HALT_ACK sozinho NUNCA pode transicionar para STOPPED (I-15)"
    );

    // 3) Qualquer tentativa de liquidar resultado tardio com o token_id revogado deve ser rejeitada.
    let late_receipt = Ed25519JobProtocolCrypto::sign_receipt(
        JobReceipt {
            receipt_id: "rcpt-late-after-halt-ack".to_owned(),
            job_id: desc.job_id.clone(),
            token_id: token.token_id.clone(),
            provider_did: desc.provider_did.clone(),
            scope_digest: desc.scope_digest,
            result_digest: hash_blake3(b"output-tardio-apos-halt-ack"),
            issued_at: BASE_NOW + 5,
            provider_signature_hex: String::new(),
        },
        &provider_key,
    );
    let late_err = engine
        .verify_receipt_and_settle(&desc.job_id, late_receipt, BASE_NOW + 6)
        .expect_err("resultado tardio após revogação/HALT_ACK deve ser rejeitado");
    assert!(matches!(late_err, JobProtocolError::TokenRevoked { .. }));

    // 4) Prova de término forjada não pode promover HALT_ACK para STOPPED.
    let forged_proof = WorkerTerminationProof {
        job_id: desc.job_id.clone(),
        token_id: token.token_id.clone(),
        worker_did: desc.provider_did.clone(),
        terminated_at: BASE_NOW + 7,
        signature_hex: "11".repeat(64),
    };
    let proof_err = engine
        .confirm_stopped_with_worker_proof(&desc.job_id, forged_proof, BASE_NOW + 8)
        .expect_err("prova de término forjada deve ser rejeitada");
    assert!(matches!(
        proof_err,
        JobProtocolError::StopConfirmationRejected { .. }
    ));
    assert!(!engine.job(&desc.job_id).unwrap().is_stopped());

    // 5) Expiração de lease com evidência de isolamento nula também é rejeitada.
    let zero_iso_err = engine
        .confirm_stopped_with_lease_expiry(&desc.job_id, Digest32::ZERO, token.expires_at + 10)
        .expect_err("isolamento sem evidência não pode transicionar para STOPPED");
    assert!(matches!(
        zero_iso_err,
        JobProtocolError::StopConfirmationRejected { .. }
    ));
    assert!(!engine.job(&desc.job_id).unwrap().is_stopped());

    let _ = std::fs::remove_dir_all(&dir);
}

/// **Teste de consumidor E2E obrigatório sobre socket Unix real (`I-09`, `I-10`, `I-12`, `I-15`):**
/// Exercita os handlers IPC reais do [`SidecarServer`] conectados ao [`SidecarJobProtocolEngine`]
/// e ao daemon `arkhe-warden` real (`SO_PEERCRED` + SQLite WAL `revoked_grants`):
/// - rejeita `DispatchJob` sem `call_token` válido ou pulando `CheckJobAddress`;
/// - rejeita token adulterado e replay de `call_token` de uso único;
/// - persiste revogação em `revoked_grants` (WAL) em `RequestJobHalt`;
/// - garante estritamente **`ACK != STOPPED`** em `RecordJobHaltAck`;
/// - rejeita resultado tardio (`VerifyJobReceipt`) e prova forjada em `ConfirmJobStopped`;
/// - só transiciona para `STOPPED` (`stopped == true`) com `WorkerTerminationProof` válida.
#[cfg(unix)]
#[tokio::test]
async fn e2e_sidecar_ipc_rejects_dispatch_without_call_token_and_enforces_ack_not_stopped() {
    let dir = unique_test_dir("e2e-sidecar-ipc");
    let warden_db_path = dir.join("warden.sqlite");
    let warden_sock_path = dir.join("warden.sock");
    let sidecar_sock_path = dir.join("sidecar.sock");

    // 1. Inicia daemon real `arkhe-warden` sobre socket Unix 0o600 com SO_PEERCRED.
    let uid = current_effective_uid().unwrap();
    let policy = WardenPeerPolicy::new(vec![uid], vec![], vec![], None).unwrap();
    let warden_engine = Arc::new(
        WardenEngine::open_with_mode(&warden_db_path, policy, InitialWardenMode::Open)
            .expect("abrir WardenEngine em modo Open"),
    );
    let (warden_shutdown_tx, warden_shutdown_rx) = tokio::sync::watch::channel(false);
    let warden_sock_clone = warden_sock_path.clone();
    let warden_engine_clone = Arc::clone(&warden_engine);
    let warden_handle = tokio::spawn(async move {
        serve_unix_socket(&warden_sock_clone, warden_engine_clone, warden_shutdown_rx)
            .await
            .unwrap();
    });
    for _ in 0..50 {
        if warden_sock_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // 2. Constrói GovernanceEngine + SidecarJobProtocolEngine conectado via WardenIpcJobGate real.
    let sidecar_key = deterministic_key(7);
    let validator_key = deterministic_key(11);
    let operator_key = deterministic_key(13);
    let provider_key = deterministic_key(42);

    let mut validators = HashMap::new();
    validators.insert("validator_0".to_owned(), validator_key.verifying_key());
    let mut human_operators = HashMap::new();
    human_operators.insert("operator_0".to_owned(), operator_key.verifying_key());

    let gov_engine = GovernanceEngine::new(GovernanceConfig {
        sidecar_signing_key: sidecar_key.clone(),
        validators,
        byzantine_nodes: 0,
        human_operators,
        human_quorum_threshold: 1,
        lease_ttl_secs: 60,
        ledger_path: None,
        replay_journal_path: None,
        trusted_telemetry_pubkeys: vec![validator_key.verifying_key().to_bytes()],
        policy_manifest: None,
        gateway_policy: arkhe_crypto::GatewayTrustPolicy::default(),
        allowed_weights_dir: None,
    })
    .expect("construir GovernanceEngine");

    let mut checker = AllowlistAddressChecker::new();
    checker.allow_provider("did:arkhe:provider-01", "/ip4/10.20.0.10/tcp/4001");
    let mut provider_keys = BTreeMap::new();
    provider_keys.insert(
        "did:arkhe:provider-01".to_owned(),
        provider_key.verifying_key(),
    );
    let crypto = Ed25519JobProtocolCrypto::new("sidecar-issuer-01", sidecar_key, provider_keys);
    let warden_gate = BoxedWardenGate::new(WardenIpcJobGate::new(
        &warden_sock_path,
        Duration::from_secs(2),
    ));
    let job_engine = build_sidecar_job_engine(checker, warden_gate, crypto);

    let server = SidecarServer::bind(&sidecar_sock_path, gov_engine)
        .expect("vincular SidecarServer")
        .with_job_protocol_engine(job_engine);
    let (sidecar_shutdown_tx, sidecar_shutdown_rx) = tokio::sync::oneshot::channel();
    let sidecar_handle = tokio::spawn(async move { server.serve(sidecar_shutdown_rx).await });

    let client = SidecarIpcClient::new(&sidecar_sock_path);

    let desc = sample_descriptor(
        "job-e2e-ipc-001",
        "did:arkhe:provider-01",
        "/ip4/10.20.0.10/tcp/4001",
    );

    // 3. Rejeita DispatchJob sem call_token (None) antes mesmo de CHECK_ADDRESS.
    let resp_no_token = client
        .send(&IpcRequest::DispatchJob {
            job_id: desc.job_id.clone(),
            call_token: None,
            now_unix: Some(BASE_NOW),
        })
        .await
        .expect("enviar DispatchJob sem call_token");
    assert!(
        matches!(
            resp_no_token,
            IpcResponse::Error { ref message } if message.contains("call_token")
        ),
        "DispatchJob sem call_token deve falhar fechado, obtido: {resp_no_token:?}"
    );

    // 4. Rejeita IssueJobCallToken pulando CHECK_ADDRESS.
    let resp_skip_check = client
        .send(&IpcRequest::IssueJobCallToken {
            job_id: desc.job_id.clone(),
            nonce: "nonce-skip-e2e".to_owned(),
            now_unix: Some(BASE_NOW),
        })
        .await
        .expect("enviar IssueJobCallToken sem CHECK_ADDRESS");
    assert!(
        matches!(resp_skip_check, IpcResponse::Error { .. }),
        "IssueJobCallToken sem CHECK_ADDRESS deve falhar fechado, obtido: {resp_skip_check:?}"
    );

    // 5. Rejeita CheckJobAddress com endereço não autorizado.
    let bad_desc = sample_descriptor(
        "job-e2e-bad-addr",
        "did:arkhe:provider-01",
        "/ip4/198.51.100.77/tcp/9999",
    );
    let resp_bad_addr = client
        .send(&IpcRequest::CheckJobAddress {
            descriptor: bad_desc,
            now_unix: Some(BASE_NOW),
        })
        .await
        .expect("enviar CheckJobAddress com endereço não autorizado");
    assert!(
        matches!(
            resp_bad_addr,
            IpcResponse::Error { ref message } if message.contains("CHECK_ADDRESS")
        ),
        "CheckJobAddress com endereço não autorizado deve falhar fechado, obtido: {resp_bad_addr:?}"
    );

    // 6. Fluxo legítimo CHECK_ADDRESS -> CALL_TOKEN -> DISPATCH sobre Unix socket.
    let resp_check = client
        .send(&IpcRequest::CheckJobAddress {
            descriptor: desc.clone(),
            now_unix: Some(BASE_NOW),
        })
        .await
        .expect("enviar CheckJobAddress válido");
    match resp_check {
        IpcResponse::JobAddressChecked { evidence } => {
            assert_eq!(evidence.job_id, desc.job_id);
            assert_eq!(evidence.provider_did, desc.provider_did);
        }
        other => panic!("esperado JobAddressChecked, obtido: {other:?}"),
    }

    let resp_token = client
        .send(&IpcRequest::IssueJobCallToken {
            job_id: desc.job_id.clone(),
            nonce: "nonce-e2e-001".to_owned(),
            now_unix: Some(BASE_NOW + 1),
        })
        .await
        .expect("enviar IssueJobCallToken válido");
    let token = match resp_token {
        IpcResponse::JobCallTokenIssued { token } => token,
        other => panic!("esperado JobCallTokenIssued, obtido: {other:?}"),
    };

    // Token adulterado deve ser rejeitado no DispatchJob.
    let mut tampered = token.clone();
    tampered.scope_digest = hash_blake3(b"escopo-adulterado-ipc");
    let resp_tampered = client
        .send(&IpcRequest::DispatchJob {
            job_id: desc.job_id.clone(),
            call_token: Some(tampered),
            now_unix: Some(BASE_NOW + 2),
        })
        .await
        .expect("enviar DispatchJob com token adulterado");
    assert!(
        matches!(resp_tampered, IpcResponse::Error { .. }),
        "DispatchJob com call_token adulterado deve falhar fechado, obtido: {resp_tampered:?}"
    );

    // DispatchJob legítimo consome o call_token de uso único.
    let resp_dispatch = client
        .send(&IpcRequest::DispatchJob {
            job_id: desc.job_id.clone(),
            call_token: Some(token.clone()),
            now_unix: Some(BASE_NOW + 2),
        })
        .await
        .expect("enviar DispatchJob válido");
    match resp_dispatch {
        IpcResponse::JobState { record } => {
            assert_eq!(record.state, JobState::Dispatch);
        }
        other => panic!("esperado JobState(Dispatch), obtido: {other:?}"),
    }

    // Replay do mesmo call_token deve ser rejeitado fail-closed.
    let resp_replay = client
        .send(&IpcRequest::DispatchJob {
            job_id: desc.job_id.clone(),
            call_token: Some(token.clone()),
            now_unix: Some(BASE_NOW + 3),
        })
        .await
        .expect("enviar replay de DispatchJob");
    assert!(
        matches!(
            resp_replay,
            IpcResponse::Error { ref message } if message.contains("replay")
        ),
        "replay de call_token deve falhar fechado, obtido: {resp_replay:?}"
    );

    // 7. RequestJobHalt -> HALT_REQUESTED + revogação persistida em SQLite WAL (revoked_grants).
    let resp_halt = client
        .send(&IpcRequest::RequestJobHalt {
            job_id: desc.job_id.clone(),
            reason: "kill-switch operacional via IPC".to_owned(),
            now_unix: Some(BASE_NOW + 4),
        })
        .await
        .expect("enviar RequestJobHalt");
    match resp_halt {
        IpcResponse::JobHaltUpdated { record, stopped } => {
            assert_eq!(record.state, JobState::Halt);
            assert!(matches!(record.halt_state, HaltState::HaltRequested { .. }));
            assert!(!stopped, "HALT_REQUESTED nunca pode reportar stopped=true");
            assert!(!record.is_stopped());
        }
        other => panic!("esperado JobHaltUpdated(HaltRequested), obtido: {other:?}"),
    }

    // Confirma durabilidade da revogação no arquivo SQLite WAL do arkhe-warden.
    let reopened = SqliteWardenStore::open_with_mode(&warden_db_path, InitialWardenMode::Open)
        .expect("reabrir WAL do arkhe-warden");
    assert!(
        reopened.is_grant_revoked(&token.token_id).unwrap(),
        "revogação do call_token deve estar persistida em revoked_grants (WAL)"
    );

    // 8. RecordJobHaltAck -> HALT_ACK: NUNCA transiciona para STOPPED (ACK != STOPPED, I-15).
    let resp_ack = client
        .send(&IpcRequest::RecordJobHaltAck {
            job_id: desc.job_id.clone(),
            worker_did: desc.provider_did.clone(),
            acked_at: Some(BASE_NOW + 5),
        })
        .await
        .expect("enviar RecordJobHaltAck");
    match resp_ack {
        IpcResponse::JobHaltUpdated { record, stopped } => {
            assert_eq!(record.state, JobState::Halt);
            assert!(matches!(record.halt_state, HaltState::HaltAck { .. }));
            assert!(
                !stopped,
                "HALT_ACK sozinho NUNCA pode transicionar para STOPPED (I-15)"
            );
            assert!(!record.is_stopped());
        }
        other => panic!("esperado JobHaltUpdated(HaltAck), obtido: {other:?}"),
    }

    // GetJobState confirma que o job continua não-parado após HALT_ACK.
    let resp_state = client
        .send(&IpcRequest::GetJobState {
            job_id: desc.job_id.clone(),
        })
        .await
        .expect("consultar GetJobState após HALT_ACK");
    match resp_state {
        IpcResponse::JobState { record } => {
            assert!(matches!(record.halt_state, HaltState::HaltAck { .. }));
            assert!(!record.is_stopped());
        }
        other => panic!("esperado JobState após HALT_ACK, obtido: {other:?}"),
    }

    // Resultado tardio após HALT_ACK deve ser rejeitado fail-closed (token revogado no WAL).
    let late_receipt = Ed25519JobProtocolCrypto::sign_receipt(
        JobReceipt {
            receipt_id: "rcpt-e2e-late-001".to_owned(),
            job_id: desc.job_id.clone(),
            token_id: token.token_id.clone(),
            provider_did: desc.provider_did.clone(),
            scope_digest: desc.scope_digest,
            result_digest: hash_blake3(b"output-tardio-ipc"),
            issued_at: BASE_NOW + 6,
            provider_signature_hex: String::new(),
        },
        &provider_key,
    );
    let resp_late = client
        .send(&IpcRequest::VerifyJobReceipt {
            job_id: desc.job_id.clone(),
            receipt: late_receipt,
            now_unix: Some(BASE_NOW + 7),
        })
        .await
        .expect("enviar VerifyJobReceipt tardio");
    assert!(
        matches!(
            resp_late,
            IpcResponse::Error { ref message } if message.contains("revogado")
        ),
        "resultado tardio após HALT_ACK deve falhar fechado por token revogado, obtido: {resp_late:?}"
    );

    // 9. ConfirmJobStopped com prova forjada deve falhar fechado e manter !is_stopped().
    let forged_proof = WorkerTerminationProof {
        job_id: desc.job_id.clone(),
        token_id: token.token_id.clone(),
        worker_did: desc.provider_did.clone(),
        terminated_at: BASE_NOW + 8,
        signature_hex: "aa".repeat(64),
    };
    let resp_forged_stop = client
        .send(&IpcRequest::ConfirmJobStopped {
            job_id: desc.job_id.clone(),
            confirmation: JobStopConfirmationInput::SignedWorkerTermination {
                proof: forged_proof,
            },
            now_unix: Some(BASE_NOW + 9),
        })
        .await
        .expect("enviar ConfirmJobStopped com prova forjada");
    assert!(
        matches!(resp_forged_stop, IpcResponse::Error { .. }),
        "ConfirmJobStopped com prova forjada deve falhar fechado, obtido: {resp_forged_stop:?}"
    );

    // 10. ConfirmJobStopped com WorkerTerminationProof assinada válida -> STOPPED (stopped == true).
    let valid_proof = Ed25519JobProtocolCrypto::sign_termination_proof(
        WorkerTerminationProof {
            job_id: desc.job_id.clone(),
            token_id: token.token_id.clone(),
            worker_did: desc.provider_did.clone(),
            terminated_at: BASE_NOW + 10,
            signature_hex: String::new(),
        },
        &provider_key,
    );
    let resp_stopped = client
        .send(&IpcRequest::ConfirmJobStopped {
            job_id: desc.job_id.clone(),
            confirmation: JobStopConfirmationInput::SignedWorkerTermination { proof: valid_proof },
            now_unix: Some(BASE_NOW + 11),
        })
        .await
        .expect("enviar ConfirmJobStopped válido");
    match resp_stopped {
        IpcResponse::JobHaltUpdated { record, stopped } => {
            assert!(
                stopped,
                "ConfirmJobStopped válido deve reportar stopped=true"
            );
            assert!(record.is_stopped());
            assert!(matches!(
                record.halt_state,
                HaltState::Stopped {
                    confirmation: StopConfirmation::SignedWorkerTermination(_),
                    ..
                }
            ));
        }
        other => panic!("esperado JobHaltUpdated(Stopped), obtido: {other:?}"),
    }

    let _ = sidecar_shutdown_tx.send(());
    let _ = sidecar_handle.await;
    let _ = warden_shutdown_tx.send(true);
    let _ = warden_handle.await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// P4-R2 / ADV-SA-04: TOCTOU ponta a ponta em processo único com W3C Bitstring
// Status List (`arkhe-kya-status`) + receptor-alvo (`governance-sidecar`).
// ============================================================================

fn build_signed_bitstring_envelope(
    issuer_key: &SigningKey,
    passport_digest: &str,
    status_list_index: u32,
    sequence: u32,
    valid_from: u64,
    valid_until: u64,
    revoked_bit: bool,
) -> (
    arkhe_kya_status::AtomicStatusPolicy,
    arkhe_kya_status::StatusEnvelope,
) {
    use arkhe_kya_primitives::did_key;
    use arkhe_kya_status::{
        binding_payload, encode_bitstring_gzip, list_payload, AtomicStatusPolicy, PassportStatus,
        SignedStatusList, StatusEnvelope, StatusList, StatusPurpose, LABEL, STATUS_PROFILE,
    };
    use ed25519_dalek::Signer;

    let issuer = did_key(issuer_key.verifying_key().as_bytes());
    let mut raw = vec![0u8; 16 * 1024];
    if revoked_bit {
        raw[(status_list_index as usize) / 8] |= 0x80 >> (status_list_index % 8);
    }
    let encoded_list = encode_bitstring_gzip(&raw).expect("codificar W3C BSL v1.0");
    let binding = PassportStatus {
        profile: STATUS_PROFILE.to_owned(),
        label: LABEL.to_owned(),
        issuer: issuer.clone(),
        passport_digest: passport_digest.to_owned(),
        status_list_credential: "https://status.arkhe.test/list/1".to_owned(),
        status_list_index,
        status_purpose: StatusPurpose::Revocation,
    };
    let list = StatusList {
        profile: STATUS_PROFILE.to_owned(),
        label: LABEL.to_owned(),
        id: binding.status_list_credential.clone(),
        issuer: issuer.clone(),
        status_purpose: StatusPurpose::Revocation,
        sequence,
        valid_from,
        valid_until,
        encoded_list,
    };
    let binding_signature = hex::encode(
        issuer_key
            .sign(&binding_payload(&binding).expect("binding_payload"))
            .to_bytes(),
    );
    let list_signature = hex::encode(
        issuer_key
            .sign(&list_payload(&list).expect("list_payload"))
            .to_bytes(),
    );
    let envelope = StatusEnvelope {
        binding,
        binding_signature,
        status_list: Some(SignedStatusList {
            list,
            signature: list_signature,
        }),
    };
    let policy = AtomicStatusPolicy {
        trusted_issuer: issuer,
        expected_passport_digest: passport_digest.to_owned(),
        required_purpose: StatusPurpose::Revocation,
        max_snapshot_age_seconds: 300,
    };
    (policy, envelope)
}

/// **P4-R2 / `ADV-SA-04`**: prova TOCTOU ponta a ponta em processo único combinando mutação
/// concorrente do bit na W3C Bitstring Status List (`arkhe-kya-status`) com barreira de
/// sincronização imediatamente antes do aceite de `DISPATCH` no `governance-sidecar`.
#[test]
fn adv_sa_04_concurrent_bitstring_revocation_blocks_dispatch_without_toctou_window() {
    use arkhe_core::ERR_REVOKED_AT_USE;
    use arkhe_kya_status::AtomicBitstringStatusListStore;
    use governance_sidecar::BitstringStatusWardenGate;
    use std::sync::Barrier;

    let dir = unique_test_dir("adv-sa-04-toctou");
    let db_path = dir.join("warden.sqlite");
    let warden_store = Arc::new(Mutex::new(
        SqliteWardenStore::open_with_mode(&db_path, InitialWardenMode::Open)
            .expect("abrir SqliteWardenStore WAL"),
    ));
    let sqlite_gate =
        SqliteWardenJobGate::new(Arc::clone(&warden_store), "governance-sidecar:test");

    let status_issuer_key = deterministic_key(901);
    let requester_did = "did:arkhe:requester-01";
    let provider_did = "did:arkhe:provider-01";
    let requester_digest = "11".repeat(32);
    let provider_digest = "22".repeat(32);

    let status_store = Arc::new(AtomicBitstringStatusListStore::new());
    let (req_policy, req_env) = build_signed_bitstring_envelope(
        &status_issuer_key,
        &requester_digest,
        0,
        7,
        BASE_NOW - 10,
        BASE_NOW + 600,
        false,
    );
    let (prov_policy, prov_env_initial) = build_signed_bitstring_envelope(
        &status_issuer_key,
        &provider_digest,
        3,
        7,
        BASE_NOW - 10,
        BASE_NOW + 600,
        false,
    );
    status_store
        .register_subject(requester_did, req_policy, req_env, 7)
        .expect("registrar status inicial do requester");
    status_store
        .register_subject(provider_did, prov_policy, prov_env_initial, 7)
        .expect("registrar status inicial do provider");

    let gated_warden = BitstringStatusWardenGate::new(sqlite_gate, Arc::clone(&status_store));
    let provider_key = deterministic_key(42);
    let issuer_key = deterministic_key(7);
    let mut checker = AllowlistAddressChecker::new();
    checker.allow_provider(provider_did, "/ip4/10.20.0.10/tcp/4001");
    let mut provider_keys = BTreeMap::new();
    provider_keys.insert(provider_did.to_owned(), provider_key.verifying_key());
    let crypto = Ed25519JobProtocolCrypto::new("sidecar-issuer-01", issuer_key, provider_keys);
    let mut engine = build_sidecar_job_engine(checker, gated_warden, crypto);

    // 1. Time-of-Check (TOC): bit=0, fluxo chega até emissão válida de CallToken.
    let desc = sample_descriptor(
        "job-adv-sa-04-toctou",
        provider_did,
        "/ip4/10.20.0.10/tcp/4001",
    );
    engine.discover(desc.clone()).expect("discover");
    engine.negotiate(&desc.job_id).expect("negotiate");
    engine
        .check_address(&desc.job_id, BASE_NOW)
        .expect("check_address");
    let call_token = engine
        .issue_call_token(&desc.job_id, "nonce-adv-sa-04-001", BASE_NOW + 1)
        .expect("issue_call_token deve passar com bit=0");
    assert_eq!(engine.job(&desc.job_id).unwrap().state, JobState::CallToken);

    // 2. Barreira concorrente em processo único:
    //    - Thread revogadora muta o bit 0 -> 1 na W3C Bitstring Status List (sequence 7 -> 8)
    //      e publica atomicamente antes de liberar a barreira `revocation_committed`.
    //    - Thread receptora aguarda a barreira e tenta aceitar `dispatch` imediatamente.
    let start_barrier = Arc::new(Barrier::new(2));
    let revocation_committed = Arc::new(Barrier::new(2));

    let revoker_store = Arc::clone(&status_store);
    let revoker_start = Arc::clone(&start_barrier);
    let revoker_committed = Arc::clone(&revocation_committed);
    let revoker_handle = std::thread::spawn(move || {
        let (_policy, revoked_env) = build_signed_bitstring_envelope(
            &status_issuer_key,
            &provider_digest,
            3,
            8,
            BASE_NOW,
            BASE_NOW + 600,
            true,
        );
        revoker_start.wait();
        let published_seq = revoker_store
            .publish_snapshot(provider_did, revoked_env)
            .expect("publicar bitstring revogada atomicamente");
        assert_eq!(published_seq, 8);
        revoker_committed.wait();
    });

    start_barrier.wait();
    revocation_committed.wait();

    // 3. Time-of-Use (TOU): aceite de dispatch DEVE falhar fechado com REVOKED_AT_USE.
    let err = engine
        .dispatch(&desc.job_id, &call_token, BASE_NOW + 2)
        .expect_err(
            "dispatch após mutação concorrente do bit deve falhar fechado com REVOKED_AT_USE",
        );
    revoker_handle.join().expect("thread revogadora sem panic");

    match &err {
        JobProtocolError::RevokedAtUse { subject, reason } => {
            assert_eq!(subject, provider_did);
            assert!(
                reason.contains("CredentialRevoked"),
                "motivo deve refletir CredentialRevoked da W3C Bitstring Status List, obtido: {reason}"
            );
        }
        other => panic!("esperado JobProtocolError::RevokedAtUse, obtido: {other:?}"),
    }
    assert!(
        err.to_string().contains(ERR_REVOKED_AT_USE),
        "mensagem de erro deve conter {ERR_REVOKED_AT_USE}, obtido: {err}"
    );
    assert_eq!(
        engine.job(&desc.job_id).unwrap().state,
        JobState::CallToken,
        "estado do job NÃO pode transicionar para Dispatch após revogação no aceite"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// **P4-R2 / `ADV-SA-04` (IPC real)**: prova o mesmo bloqueio TOCTOU ponta a ponta através do
/// `SidecarServer` + `SidecarIpcClient` (`IpcRequest::DispatchJob`) em processo único.
#[cfg(unix)]
#[tokio::test]
async fn adv_sa_04_ipc_dispatch_rejects_concurrent_bitstring_revocation_fail_closed() {
    use arkhe_core::ERR_REVOKED_AT_USE;
    use arkhe_kya_status::AtomicBitstringStatusListStore;
    use governance_sidecar::BitstringStatusWardenGate;
    use std::sync::Barrier;

    let dir = unique_test_dir("adv-sa-04-ipc");
    let db_path = dir.join("warden.sqlite");
    let sidecar_sock = dir.join("sidecar.sock");

    let warden_store = Arc::new(Mutex::new(
        SqliteWardenStore::open_with_mode(&db_path, InitialWardenMode::Open)
            .expect("abrir SqliteWardenStore WAL"),
    ));
    let sqlite_gate = SqliteWardenJobGate::new(Arc::clone(&warden_store), "governance-sidecar:ipc");

    let status_issuer_key = deterministic_key(902);
    let requester_did = "did:arkhe:requester-01";
    let provider_did = "did:arkhe:provider-01";
    let requester_digest = "33".repeat(32);
    let provider_digest = "44".repeat(32);

    let status_store = Arc::new(AtomicBitstringStatusListStore::new());
    let (req_policy, req_env) = build_signed_bitstring_envelope(
        &status_issuer_key,
        &requester_digest,
        0,
        10,
        BASE_NOW - 10,
        BASE_NOW + 600,
        false,
    );
    let (prov_policy, prov_env_initial) = build_signed_bitstring_envelope(
        &status_issuer_key,
        &provider_digest,
        5,
        10,
        BASE_NOW - 10,
        BASE_NOW + 600,
        false,
    );
    status_store
        .register_subject(requester_did, req_policy, req_env, 10)
        .expect("registrar requester");
    status_store
        .register_subject(provider_did, prov_policy, prov_env_initial, 10)
        .expect("registrar provider");

    let gated_warden = BoxedWardenGate::new(BitstringStatusWardenGate::new(
        sqlite_gate,
        Arc::clone(&status_store),
    ));

    let provider_key = deterministic_key(142);
    let issuer_key = deterministic_key(107);
    let mut checker = AllowlistAddressChecker::new();
    checker.allow_provider(provider_did, "/ip4/10.20.0.10/tcp/4001");
    let mut provider_keys = BTreeMap::new();
    provider_keys.insert(provider_did.to_owned(), provider_key.verifying_key());
    let crypto = Ed25519JobProtocolCrypto::new("sidecar-issuer-ipc", issuer_key, provider_keys);
    let job_engine = build_sidecar_job_engine(checker, gated_warden, crypto);

    let validator_key = deterministic_key(311);
    let operator_key = deterministic_key(313);
    let mut validators = HashMap::new();
    validators.insert("validator_0".to_owned(), validator_key.verifying_key());
    let mut human_operators = HashMap::new();
    human_operators.insert("operator_0".to_owned(), operator_key.verifying_key());

    let gov_engine = GovernanceEngine::new(GovernanceConfig {
        sidecar_signing_key: deterministic_key(301),
        validators,
        byzantine_nodes: 0,
        human_operators,
        human_quorum_threshold: 1,
        lease_ttl_secs: 60,
        ledger_path: None,
        replay_journal_path: None,
        trusted_telemetry_pubkeys: vec![validator_key.verifying_key().to_bytes()],
        policy_manifest: None,
        gateway_policy: arkhe_crypto::GatewayTrustPolicy::default(),
        allowed_weights_dir: None,
    })
    .expect("GovernanceEngine");

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = SidecarServer::bind(&sidecar_sock, gov_engine)
        .expect("bind SidecarServer")
        .with_job_protocol_engine(job_engine);
    let server_handle = tokio::spawn(async move { server.serve(shutdown_rx).await });
    tokio::time::sleep(Duration::from_millis(20)).await;

    let client = SidecarIpcClient::new(&sidecar_sock);
    let desc = sample_descriptor(
        "job-adv-sa-04-ipc-001",
        provider_did,
        "/ip4/10.20.0.10/tcp/4001",
    );

    let resp_addr = client
        .send(&IpcRequest::CheckJobAddress {
            descriptor: desc.clone(),
            now_unix: Some(BASE_NOW),
        })
        .await
        .expect("CheckJobAddress");
    assert!(matches!(resp_addr, IpcResponse::JobAddressChecked { .. }));

    let resp_tok = client
        .send(&IpcRequest::IssueJobCallToken {
            job_id: desc.job_id.clone(),
            nonce: "nonce-adv-sa-04-ipc-001".to_owned(),
            now_unix: Some(BASE_NOW + 1),
        })
        .await
        .expect("IssueJobCallToken");
    let token = match resp_tok {
        IpcResponse::JobCallTokenIssued { token } => token,
        other => panic!("esperado JobCallTokenIssued, obtido: {other:?}"),
    };

    // Mutação concorrente da W3C Bitstring Status List imediatamente antes do DispatchJob IPC.
    let barrier = Arc::new(Barrier::new(2));
    let revoker_barrier = Arc::clone(&barrier);
    let revoker_store = Arc::clone(&status_store);
    let revoker = std::thread::spawn(move || {
        let (_policy, revoked_env) = build_signed_bitstring_envelope(
            &status_issuer_key,
            &provider_digest,
            5,
            11,
            BASE_NOW,
            BASE_NOW + 600,
            true,
        );
        revoker_store
            .publish_snapshot(provider_did, revoked_env)
            .expect("publicar revogação concorrente");
        revoker_barrier.wait();
    });
    barrier.wait();
    revoker.join().expect("thread revogadora IPC");

    let resp_dispatch = client
        .send(&IpcRequest::DispatchJob {
            job_id: desc.job_id.clone(),
            call_token: Some(token),
            now_unix: Some(BASE_NOW + 2),
        })
        .await
        .expect("enviar DispatchJob");
    assert!(
        matches!(
            resp_dispatch,
            IpcResponse::Error { ref message } if message.contains(ERR_REVOKED_AT_USE)
        ),
        "DispatchJob IPC deve falhar fechado com {ERR_REVOKED_AT_USE}, obtido: {resp_dispatch:?}"
    );

    let resp_state = client
        .send(&IpcRequest::GetJobState {
            job_id: desc.job_id.clone(),
        })
        .await
        .expect("GetJobState");
    match resp_state {
        IpcResponse::JobState { record } => {
            assert_eq!(
                record.state,
                JobState::CallToken,
                "job não pode ter sido despachado após revogação concorrente"
            );
        }
        other => panic!("esperado JobState, obtido: {other:?}"),
    }

    let _ = shutdown_tx.send(());
    let _ = server_handle.await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Controle positivo e negativo fail-closed para `BitstringStatusWardenGate`:
/// - bit=0 válido permite `DISPATCH`;
/// - rollback de `sequence` é rejeitado por `publish_snapshot`;
/// - sujeito sem snapshot registrado falha fechado no aceite.
#[test]
fn adv_sa_04_control_valid_bitstring_allows_dispatch_and_missing_status_fails_closed() {
    use arkhe_kya_status::AtomicBitstringStatusListStore;
    use governance_sidecar::BitstringStatusWardenGate;

    let dir = unique_test_dir("adv-sa-04-control");
    let db_path = dir.join("warden.sqlite");
    let warden_store = Arc::new(Mutex::new(
        SqliteWardenStore::open_with_mode(&db_path, InitialWardenMode::Open)
            .expect("abrir SqliteWardenStore WAL"),
    ));
    let sqlite_gate =
        SqliteWardenJobGate::new(Arc::clone(&warden_store), "governance-sidecar:ctrl");

    let status_issuer_key = deterministic_key(903);
    let requester_did = "did:arkhe:requester-01";
    let provider_did = "did:arkhe:provider-01";
    let unregistered_provider = "did:arkhe:provider-unregistered";

    let status_store = Arc::new(AtomicBitstringStatusListStore::new());
    let (req_policy, req_env) = build_signed_bitstring_envelope(
        &status_issuer_key,
        &"55".repeat(32),
        0,
        20,
        BASE_NOW - 10,
        BASE_NOW + 600,
        false,
    );
    let (prov_policy, prov_env) = build_signed_bitstring_envelope(
        &status_issuer_key,
        &"66".repeat(32),
        1,
        20,
        BASE_NOW - 10,
        BASE_NOW + 600,
        false,
    );
    status_store
        .register_subject(requester_did, req_policy, req_env, 20)
        .unwrap();
    status_store
        .register_subject(provider_did, prov_policy, prov_env, 20)
        .unwrap();

    // Rollback de sequence (19 < 20) deve ser rejeitado pelo store atômico.
    let (_p, stale_seq_env) = build_signed_bitstring_envelope(
        &status_issuer_key,
        &"66".repeat(32),
        1,
        19,
        BASE_NOW - 10,
        BASE_NOW + 600,
        false,
    );
    assert_eq!(
        status_store
            .publish_snapshot(provider_did, stale_seq_env)
            .unwrap_err(),
        "STATUS_LIST_MISMATCH_OR_ROLLBACK"
    );

    let gated_warden = BitstringStatusWardenGate::new(sqlite_gate, Arc::clone(&status_store));
    let provider_key = deterministic_key(42);
    let issuer_key = deterministic_key(7);
    let mut checker = AllowlistAddressChecker::new();
    checker.allow_provider(provider_did, "/ip4/10.20.0.10/tcp/4001");
    checker.allow_provider(unregistered_provider, "/ip4/10.20.0.11/tcp/4001");
    let mut provider_keys = BTreeMap::new();
    provider_keys.insert(provider_did.to_owned(), provider_key.verifying_key());
    provider_keys.insert(
        unregistered_provider.to_owned(),
        provider_key.verifying_key(),
    );
    let crypto = Ed25519JobProtocolCrypto::new("sidecar-issuer-ctrl", issuer_key, provider_keys);
    let mut engine = build_sidecar_job_engine(checker, gated_warden, crypto);

    // Controle positivo: bit=0 válido -> Dispatch aceito.
    let ok_desc = sample_descriptor("job-adv-sa-04-ok", provider_did, "/ip4/10.20.0.10/tcp/4001");
    engine.discover(ok_desc.clone()).unwrap();
    engine.negotiate(&ok_desc.job_id).unwrap();
    engine.check_address(&ok_desc.job_id, BASE_NOW).unwrap();
    let ok_tok = engine
        .issue_call_token(&ok_desc.job_id, "nonce-adv-sa-04-ok", BASE_NOW + 1)
        .unwrap();
    let dispatched = engine
        .dispatch(&ok_desc.job_id, &ok_tok, BASE_NOW + 2)
        .expect("bit=0 válido deve permitir dispatch");
    assert_eq!(dispatched.state, JobState::Dispatch);

    // Controle negativo fail-closed: provedor sem status registrado falha fechado no dispatch.
    let missing_desc = sample_descriptor(
        "job-adv-sa-04-missing",
        unregistered_provider,
        "/ip4/10.20.0.11/tcp/4001",
    );
    engine.discover(missing_desc.clone()).unwrap();
    engine.negotiate(&missing_desc.job_id).unwrap();
    engine
        .check_address(&missing_desc.job_id, BASE_NOW)
        .unwrap();
    let missing_tok = engine
        .issue_call_token(
            &missing_desc.job_id,
            "nonce-adv-sa-04-missing",
            BASE_NOW + 1,
        )
        .unwrap();
    let missing_err = engine
        .dispatch(&missing_desc.job_id, &missing_tok, BASE_NOW + 2)
        .expect_err("provedor sem W3C Bitstring Status List deve falhar fechado");
    assert!(
        matches!(missing_err, JobProtocolError::WardenUnavailable { .. }),
        "esperado WardenUnavailable fail-closed para status ausente, obtido: {missing_err:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// **Teste negativo obrigatório (`P4-R3` / `ADV-SA-06`):**
/// Quando um `principal` estiver em quarentena no `arkhe-warden` (`GrantDenyReason::PrincipalQuarantined`),
/// tanto [`SqliteWardenJobGate`] quanto [`WardenIpcJobGate`] devem falhar fechado com
/// [`JobProtocolError::ProviderQuarantined`] em `check_warden_allowance` (bloqueando `CALL_TOKEN`
/// e `DISPATCH`), e `WardenIpcJobGate::is_token_revoked` deve falhar fechado com
/// [`JobProtocolError::ProviderQuarantined`] (nunca `Ok(false)`).
#[cfg(unix)]
#[tokio::test]
async fn neg_warden_principal_quarantined_blocks_call_token_and_dispatch_fail_closed() {
    use arkhe_core::WardenGate;
    use arkhe_warden::{
        CogSubversionAttempt, CogSubversionKind, UnixSocketWardenClient, WardenClient,
    };

    // Parte A: SqliteWardenJobGate — quarentena de requester bloqueia CALL_TOKEN e
    // quarentena de provider bloqueia DISPATCH com ProviderQuarantined.
    {
        let (dir, _db_path, store, mut engine, _provider_key) =
            build_sqlite_harness("neg-p4-r3-sqlite-req", InitialWardenMode::Open);

        let desc = sample_descriptor(
            "job-quarantined-requester",
            "did:arkhe:provider-01",
            "/ip4/10.20.0.10/tcp/4001",
        );
        engine.discover(desc.clone()).unwrap();
        engine.negotiate(&desc.job_id).unwrap();
        engine.check_address(&desc.job_id, BASE_NOW).unwrap();

        let attempt = CogSubversionAttempt {
            emitter_principal: desc.requester_did.clone(),
            kind: CogSubversionKind::ResetSpoofing,
            target_grant_id: Some("grant-p4-r3-req".to_owned()),
            detail: "P4-R3: requester em quarentena por subversão COG".to_owned(),
        };
        store
            .lock()
            .unwrap()
            .quarantine_cog_subversion_and_engage_freeze_gate(
                &attempt,
                "warden-test",
                BASE_NOW as i64,
            )
            .expect("persistir quarentena P4-R3 do requester");

        let direct_gate = SqliteWardenJobGate::new(Arc::clone(&store), "governance-sidecar:test");
        let direct_err = direct_gate
            .check_warden_allowance(
                "grant-p4-r3-req",
                &desc.requester_did,
                "arkhe.job.issue_call_token",
                "scope-p4-r3",
                BASE_NOW + 1,
            )
            .expect_err(
                "check_warden_allowance SQLite deve falhar fechado para principal em quarentena",
            );
        assert!(
            matches!(
                direct_err,
                JobProtocolError::ProviderQuarantined { ref provider_did }
                    if provider_did == &desc.requester_did
            ),
            "esperado ProviderQuarantined para requester, obtido: {direct_err:?}"
        );

        let issue_err = engine
            .issue_call_token(&desc.job_id, "nonce-p4-r3-req", BASE_NOW + 1)
            .expect_err("issue_call_token deve falhar fechado para requester em quarentena");
        assert!(
            matches!(
                issue_err,
                JobProtocolError::ProviderQuarantined { ref provider_did }
                    if provider_did == &desc.requester_did
            ),
            "esperado ProviderQuarantined em issue_call_token, obtido: {issue_err:?}"
        );
        assert_eq!(
            engine.job(&desc.job_id).unwrap().state,
            JobState::CheckAddress
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    {
        let (dir, _db_path, store, mut engine, _provider_key) =
            build_sqlite_harness("neg-p4-r3-sqlite-prov", InitialWardenMode::Open);

        let desc = sample_descriptor(
            "job-quarantined-provider",
            "did:arkhe:provider-01",
            "/ip4/10.20.0.10/tcp/4001",
        );
        engine.discover(desc.clone()).unwrap();
        engine.negotiate(&desc.job_id).unwrap();
        engine.check_address(&desc.job_id, BASE_NOW).unwrap();
        let token = engine
            .issue_call_token(&desc.job_id, "nonce-p4-r3-prov", BASE_NOW + 1)
            .unwrap();

        let attempt = CogSubversionAttempt {
            emitter_principal: desc.provider_did.clone(),
            kind: CogSubversionKind::ResetSpoofing,
            target_grant_id: Some(token.token_id.clone()),
            detail: "P4-R3: provedor em quarentena por subversão COG".to_owned(),
        };
        store
            .lock()
            .unwrap()
            .quarantine_cog_subversion_and_engage_freeze_gate(
                &attempt,
                "warden-test",
                (BASE_NOW + 1) as i64,
            )
            .expect("persistir quarentena P4-R3 do provedor");

        let dispatch_err = engine
            .dispatch(&desc.job_id, &token, BASE_NOW + 2)
            .expect_err("dispatch deve falhar fechado para provedor em quarentena");
        assert!(
            matches!(
                dispatch_err,
                JobProtocolError::ProviderQuarantined { ref provider_did }
                    if provider_did == &desc.provider_did
            ),
            "esperado ProviderQuarantined em dispatch, obtido: {dispatch_err:?}"
        );
        assert_eq!(engine.job(&desc.job_id).unwrap().state, JobState::CallToken);

        let _ = std::fs::remove_dir_all(&dir);
    }

    // Parte B: WardenIpcJobGate sobre daemon `arkhe-warden` real (socket Unix SO_PEERCRED).
    {
        let dir = unique_test_dir("neg-p4-r3-ipc");
        let db_path = dir.join("warden-p4-r3.sqlite");
        let sock_path = dir.join("warden-p4-r3.sock");

        let uid = current_effective_uid().unwrap();
        let policy = WardenPeerPolicy::new(vec![uid], vec![], vec![], None).unwrap();
        let warden_engine = Arc::new(
            WardenEngine::open_with_mode(&db_path, policy, InitialWardenMode::Open)
                .expect("abrir WardenEngine em modo Open"),
        );

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let server_sock = sock_path.clone();
        let server_engine = Arc::clone(&warden_engine);
        let server_handle = tokio::spawn(async move {
            serve_unix_socket(&server_sock, server_engine, shutdown_rx)
                .await
                .unwrap();
        });

        for _ in 0..50 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let warden_client = UnixSocketWardenClient::new(sock_path.clone(), Duration::from_secs(2));
        let quarantined_requester = "did:arkhe:requester-01";
        let req_attempt = CogSubversionAttempt {
            emitter_principal: quarantined_requester.to_owned(),
            kind: CogSubversionKind::ResetSpoofing,
            target_grant_id: Some("grant-p4-r3-ipc-req".to_owned()),
            detail: "P4-R3 IPC: requester em quarentena permanente".to_owned(),
        };
        warden_client
            .report_cog_subversion(&req_attempt)
            .await
            .expect("registrar quarentena P4-R3 via IPC");

        let verifier_attempt = CogSubversionAttempt {
            emitter_principal: "governance-sidecar:verifier".to_owned(),
            kind: CogSubversionKind::ResetSpoofing,
            target_grant_id: Some("grant-p4-r3-ipc-verifier".to_owned()),
            detail: "P4-R3 IPC: verificador do sidecar em quarentena".to_owned(),
        };
        warden_client
            .report_cog_subversion(&verifier_attempt)
            .await
            .expect("registrar quarentena P4-R3 do verificador via IPC");

        let sock_for_blocking = sock_path.clone();
        let (direct_res, issue_res, job_state, revoked_res) =
            tokio::task::spawn_blocking(move || {
                let mut checker = AllowlistAddressChecker::new();
                checker.allow_provider("did:arkhe:provider-01", "/ip4/10.20.0.10/tcp/4001");
                let provider_key = deterministic_key(42);
                let mut provider_keys = BTreeMap::new();
                provider_keys.insert(
                    "did:arkhe:provider-01".to_owned(),
                    provider_key.verifying_key(),
                );
                let crypto = Ed25519JobProtocolCrypto::new(
                    "sidecar-issuer-01",
                    deterministic_key(7),
                    provider_keys,
                );
                let warden_ipc = WardenIpcJobGate::new(&sock_for_blocking, Duration::from_secs(2));

                let direct_res = warden_ipc.check_warden_allowance(
                    "grant-p4-r3-ipc-req",
                    quarantined_requester,
                    "arkhe.job.issue_call_token",
                    "scope-p4-r3-ipc",
                    BASE_NOW + 1,
                );
                let revoked_res = warden_ipc.is_token_revoked("ctok-p4-r3-ipc-check");

                let mut engine = build_sidecar_job_engine(checker, warden_ipc, crypto);
                let desc = sample_descriptor(
                    "job-p4-r3-ipc",
                    "did:arkhe:provider-01",
                    "/ip4/10.20.0.10/tcp/4001",
                );
                engine.discover(desc.clone()).unwrap();
                engine.negotiate(&desc.job_id).unwrap();
                engine.check_address(&desc.job_id, BASE_NOW).unwrap();
                let issue_res =
                    engine.issue_call_token(&desc.job_id, "nonce-p4-r3-ipc", BASE_NOW + 1);
                let job_state = engine.job(&desc.job_id).unwrap().state;

                (direct_res, issue_res, job_state, revoked_res)
            })
            .await
            .unwrap();

        assert!(
            matches!(
                direct_res,
                Err(JobProtocolError::ProviderQuarantined { ref provider_did })
                    if provider_did == quarantined_requester
            ),
            "WardenIpcJobGate::check_warden_allowance deve retornar ProviderQuarantined, obtido: {direct_res:?}"
        );
        assert!(
            matches!(
                issue_res,
                Err(JobProtocolError::ProviderQuarantined { ref provider_did })
                    if provider_did == quarantined_requester
            ),
            "issue_call_token via WardenIpcJobGate deve retornar ProviderQuarantined, obtido: {issue_res:?}"
        );
        assert_eq!(job_state, JobState::CheckAddress);
        assert!(
            matches!(
                revoked_res,
                Err(JobProtocolError::ProviderQuarantined { ref provider_did })
                    if provider_did == "governance-sidecar:verifier"
            ),
            "WardenIpcJobGate::is_token_revoked deve falhar fechado com ProviderQuarantined, obtido: {revoked_res:?}"
        );

        let _ = shutdown_tx.send(true);
        let _ = server_handle.await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
