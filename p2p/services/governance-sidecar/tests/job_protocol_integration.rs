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
    build_sidecar_job_engine, AllowlistAddressChecker, Ed25519JobProtocolCrypto,
    SidecarJobProtocolEngine, SqliteWardenJobGate, WardenIpcJobGate,
};
use std::collections::BTreeMap;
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
        let policy = WardenPeerPolicy::new(vec![uid], vec![uid], None).unwrap();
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
