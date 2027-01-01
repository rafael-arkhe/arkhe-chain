//! Testes de contrato e isolamento fora do processo para `arkhe-evidential-daemon`.
//!
//! Cobre:
//! 1. Inicialização fail-closed sem chave `ML-DSA-65`, sem UIDs permitidos ou com chave pública fixada divergente.
//! 2. Socket Unix estrito `0o600` e autenticação `SO_PEERCRED` (UID e PID).
//! 3. Verificação criptográfica `ML-DSA-65` (FIPS 204) com chave pública fixada no cliente.
//! 4. Rollback atômico âncora-antes-do-WAL (falha na âncora mantém o WAL byte a byte intacto).
//! 5. Rejeição fail-closed de provas de ancoragem forjáveis/zeradas sem `dev-insecure-anchors`.

use arkhe_core::{evidence::EvidenceEnvelope, Digest32};
use arkhe_evidential_daemon::{
    protocol::{
        AnchorCommitment, AnchorProof, EvidenceAnchor, EvidentialError, EvidentialIpcCommand,
        EvidentialPeerCredentials, EvidentialPeerPolicy, CODE_ANCHOR_FAILED_WAL_ROLLED_BACK,
        CODE_OK, CODE_UNAUTHORIZED_PEER_PID, CODE_UNAUTHORIZED_PEER_UID,
    },
    EvidentialDaemonClient, EvidentialDaemonEngine, FileLedgerEvidenceAnchor, MlDsa65DaemonSigner,
};
use arkhe_pqc_core::keygen_ml_dsa_65_from_seed;
use arkhe_wormgraph::WormGraph;
use async_trait::async_trait;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn current_uid() -> u32 {
    // SAFETY: `geteuid` é uma chamada POSIX thread-safe sem efeitos colaterais de memória.
    #[allow(unsafe_code)]
    unsafe {
        libc::geteuid()
    }
}

fn ml_dsa_65_pk_hex_for_seed(seed: [u8; 32]) -> String {
    let (pk, _sk) = keygen_ml_dsa_65_from_seed(&seed);
    hex::encode(pk.to_bytes())
}

fn sample_envelope(tag: &[u8], payload: &[u8], parents: Vec<Digest32>) -> EvidenceEnvelope {
    WormGraph::build_canonical_envelope(
        "arkhe-evidential-daemon:e2e",
        Digest32::blake3(b"arkhe:e2e:subject:v1\0", tag),
        Digest32::blake3(b"arkhe:e2e:payload:v1\0", payload),
        Some(Digest32::blake3(
            b"arkhe:e2e:policy:v1\0",
            b"strict-evidential-v1",
        )),
        parents,
    )
}

async fn wait_for_socket(sock: &Path, child: &mut Child, timeout: Duration) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if let Some(status) = child.try_wait().expect("check child status") {
            panic!("arkhe-evidential-daemon encerrou prematuramente com status {status}");
        }
        if sock.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timeout aguardando socket {}", sock.display());
}

#[allow(clippy::too_many_arguments)]
fn spawn_daemon(
    sock: &Path,
    wal: &Path,
    anchor_ledger: &Path,
    daemon_seed_hex: &str,
    daemon_pk_hex: &str,
    anchor_seed_hex: &str,
    anchor_pk_hex: &str,
    allowed_uids: &str,
    allowed_pids: Option<&str>,
) -> ChildGuard {
    let bin = env!("CARGO_BIN_EXE_arkhe-evidential-daemon");
    let mut cmd = Command::new(bin);
    cmd.arg("--socket")
        .arg(sock)
        .arg("--wal-path")
        .arg(wal)
        .arg("--anchor-ledger-path")
        .arg(anchor_ledger)
        .arg("--signing-key-seed-hex")
        .arg(daemon_seed_hex)
        .arg("--pinned-public-key-hex")
        .arg(daemon_pk_hex)
        .arg("--anchor-signing-key-seed-hex")
        .arg(anchor_seed_hex)
        .arg("--pinned-anchor-public-key-hex")
        .arg(anchor_pk_hex)
        .arg("--allowed-uids")
        .arg(allowed_uids)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    if let Some(pids) = allowed_pids {
        cmd.arg("--allowed-pids").arg(pids);
    }
    let child = cmd.spawn().expect("spawn arkhe-evidential-daemon");
    ChildGuard(child)
}

#[test]
fn daemon_rejects_startup_without_mandatory_key_uids_or_matching_pinned_pk() {
    let bin = env!("CARGO_BIN_EXE_arkhe-evidential-daemon");
    let tmp = TempDir::new().unwrap();
    let sock = tmp.path().join("failclosed.sock");
    let wal = tmp.path().join("wal.ndjson");
    let anchor = tmp.path().join("anchor.ndjson");

    // 1. Sem chave ML-DSA-65 e sem UIDs -> falha fechado.
    let missing_all = Command::new(bin)
        .env_remove("ARKHE_EVIDENTIAL_SIGNING_KEY_SEED_HEX")
        .env_remove("ARKHE_EVIDENTIAL_ANCHOR_SIGNING_KEY_SEED_HEX")
        .arg("--socket")
        .arg(&sock)
        .arg("--wal-path")
        .arg(&wal)
        .arg("--anchor-ledger-path")
        .arg(&anchor)
        .output()
        .expect("run daemon missing args");
    assert!(
        !missing_all.status.success(),
        "daemon deve recusar inicialização sem chave ML-DSA-65 e sem --allowed-uids"
    );

    // 2. Chave pública fixada divergente da seed -> falha fechado.
    let seed_a = [0x11u8; 32];
    let seed_b = [0x22u8; 32];
    let wrong_pk_hex = ml_dsa_65_pk_hex_for_seed(seed_b);
    let anchor_seed = [0x33u8; 32];
    let anchor_pk_hex = ml_dsa_65_pk_hex_for_seed(anchor_seed);

    let mismatched_pin = Command::new(bin)
        .arg("--socket")
        .arg(&sock)
        .arg("--wal-path")
        .arg(&wal)
        .arg("--anchor-ledger-path")
        .arg(&anchor)
        .arg("--signing-key-seed-hex")
        .arg(hex::encode(seed_a))
        .arg("--pinned-public-key-hex")
        .arg(&wrong_pk_hex)
        .arg("--anchor-signing-key-seed-hex")
        .arg(hex::encode(anchor_seed))
        .arg("--pinned-anchor-public-key-hex")
        .arg(&anchor_pk_hex)
        .arg("--allowed-uids")
        .arg(current_uid().to_string())
        .output()
        .expect("run daemon with mismatched pinned pk");
    assert!(
        !mismatched_pin.status.success(),
        "daemon deve recusar inicialização quando --pinned-public-key-hex diverge da chave privada"
    );
}

#[tokio::test]
async fn out_of_process_daemon_enforces_0600_socket_and_so_peercred_uid_and_pid() {
    let tmp = TempDir::new().unwrap();
    let uid = current_uid();
    let pid = std::process::id();

    let daemon_seed = [0x41u8; 32];
    let daemon_pk_hex = ml_dsa_65_pk_hex_for_seed(daemon_seed);
    let anchor_seed = [0x42u8; 32];
    let anchor_pk_hex = ml_dsa_65_pk_hex_for_seed(anchor_seed);

    // 1. Daemon com UID não autorizado via SO_PEERCRED rejeita fail-closed.
    let unauth_uid_sock = tmp.path().join("unauth-uid.sock");
    let mut unauth_uid_daemon = spawn_daemon(
        &unauth_uid_sock,
        &tmp.path().join("unauth-uid-wal.ndjson"),
        &tmp.path().join("unauth-uid-anchor.ndjson"),
        &hex::encode(daemon_seed),
        &daemon_pk_hex,
        &hex::encode(anchor_seed),
        &anchor_pk_hex,
        &uid.saturating_add(999).to_string(),
        None,
    );
    wait_for_socket(
        &unauth_uid_sock,
        &mut unauth_uid_daemon.0,
        Duration::from_secs(5),
    )
    .await;

    // Socket deve ter permissão estrita 0o600.
    let mode = std::fs::metadata(&unauth_uid_sock)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "socket evidencial deve ter modo estrito 0o600");

    let client = EvidentialDaemonClient::new(&unauth_uid_sock, &daemon_pk_hex).unwrap();
    let denied_uid = client.status().await.unwrap();
    assert!(!denied_uid.ok);
    assert_eq!(denied_uid.code, CODE_UNAUTHORIZED_PEER_UID);
    drop(unauth_uid_daemon);

    // 2. Daemon com UID autorizado mas PID não autorizado via SO_PEERCRED rejeita fail-closed.
    let unauth_pid_sock = tmp.path().join("unauth-pid.sock");
    let mut unauth_pid_daemon = spawn_daemon(
        &unauth_pid_sock,
        &tmp.path().join("unauth-pid-wal.ndjson"),
        &tmp.path().join("unauth-pid-anchor.ndjson"),
        &hex::encode(daemon_seed),
        &daemon_pk_hex,
        &hex::encode(anchor_seed),
        &anchor_pk_hex,
        &uid.to_string(),
        Some(&(pid.saturating_add(100_000)).to_string()),
    );
    wait_for_socket(
        &unauth_pid_sock,
        &mut unauth_pid_daemon.0,
        Duration::from_secs(5),
    )
    .await;

    let pid_client = EvidentialDaemonClient::new(&unauth_pid_sock, &daemon_pk_hex).unwrap();
    let denied_pid = pid_client.status().await.unwrap();
    assert!(!denied_pid.ok);
    assert_eq!(denied_pid.code, CODE_UNAUTHORIZED_PEER_PID);
    drop(unauth_pid_daemon);

    // 3. Daemon com UID e PID autorizados aceita e autentica credenciais do peer.
    let ok_sock = tmp.path().join("auth-ok.sock");
    let mut ok_daemon = spawn_daemon(
        &ok_sock,
        &tmp.path().join("auth-ok-wal.ndjson"),
        &tmp.path().join("auth-ok-anchor.ndjson"),
        &hex::encode(daemon_seed),
        &daemon_pk_hex,
        &hex::encode(anchor_seed),
        &anchor_pk_hex,
        &uid.to_string(),
        Some(&pid.to_string()),
    );
    wait_for_socket(&ok_sock, &mut ok_daemon.0, Duration::from_secs(5)).await;

    let ok_client = EvidentialDaemonClient::new(&ok_sock, &daemon_pk_hex).unwrap();
    let status = ok_client.status().await.unwrap();
    assert!(status.ok);
    assert_eq!(status.code, CODE_OK);
    assert_eq!(status.peer_uid, Some(uid));
    assert_eq!(status.peer_pid, Some(pid as i32));
}

#[tokio::test]
async fn out_of_process_daemon_enforces_pinned_ml_dsa_65_keys_and_rejects_untrusted_key() {
    let tmp = TempDir::new().unwrap();
    let uid = current_uid();

    let daemon_seed = [0x51u8; 32];
    let daemon_pk_hex = ml_dsa_65_pk_hex_for_seed(daemon_seed);
    let untrusted_pk_hex = ml_dsa_65_pk_hex_for_seed([0x99u8; 32]);
    let anchor_seed = [0x52u8; 32];
    let anchor_pk_hex = ml_dsa_65_pk_hex_for_seed(anchor_seed);

    let sock = tmp.path().join("mldsa.sock");
    let mut daemon = spawn_daemon(
        &sock,
        &tmp.path().join("mldsa-wal.ndjson"),
        &tmp.path().join("mldsa-anchor.ndjson"),
        &hex::encode(daemon_seed),
        &daemon_pk_hex,
        &hex::encode(anchor_seed),
        &anchor_pk_hex,
        &uid.to_string(),
        None,
    );
    wait_for_socket(&sock, &mut daemon.0, Duration::from_secs(5)).await;

    let env1 = sample_envelope(b"mldsa-rec-1", b"payload-1", vec![]);

    // Cliente com chave pública fixada correta verifica a assinatura ML-DSA-65 com sucesso.
    let trusted_client = EvidentialDaemonClient::new(&sock, &daemon_pk_hex).unwrap();
    let resp = trusted_client.append_evidence(env1.clone()).await.unwrap();
    assert!(resp.ok);
    assert_eq!(resp.code, CODE_OK);
    assert_eq!(resp.mmr_len, 1);
    assert_eq!(resp.wal_len, 1);
    let receipt = resp.receipt.expect("receipt ML-DSA-65 obrigatório");
    assert_eq!(receipt.record_hash_hex, env1.record_hash.to_hex());
    assert_eq!(receipt.signer_public_key_hex, daemon_pk_hex);

    // Cliente com chave pública fixada diferente rejeita o recibo do daemon (fail-closed).
    let env2 = sample_envelope(b"mldsa-rec-2", b"payload-2", vec![env1.record_hash]);
    let wrong_pin_client = EvidentialDaemonClient::new(&sock, &untrusted_pk_hex).unwrap();
    let err = wrong_pin_client
        .append_evidence(env2)
        .await
        .expect_err("cliente deve rejeitar recibo assinado por chave ML-DSA-65 não fixada");
    assert_eq!(err, EvidentialError::UntrustedSigningKey);
}

#[tokio::test]
async fn out_of_process_daemon_rolls_back_wal_atomically_on_anchor_failure() {
    let tmp = TempDir::new().unwrap();
    let uid = current_uid();

    let daemon_seed = [0x61u8; 32];
    let daemon_pk_hex = ml_dsa_65_pk_hex_for_seed(daemon_seed);
    let anchor_seed = [0x62u8; 32];
    let anchor_pk_hex = ml_dsa_65_pk_hex_for_seed(anchor_seed);

    let wal_path = tmp.path().join("rollback-wal.ndjson");
    // Aponta o ledger da âncora para um diretório existente (não-arquivo) para provocar falha real de I/O na âncora.
    let unwritable_anchor_dir = tmp.path().join("anchor-is-a-directory");
    std::fs::create_dir_all(&unwritable_anchor_dir).unwrap();

    let sock = tmp.path().join("rollback.sock");
    let mut daemon = spawn_daemon(
        &sock,
        &wal_path,
        &unwritable_anchor_dir,
        &hex::encode(daemon_seed),
        &daemon_pk_hex,
        &hex::encode(anchor_seed),
        &anchor_pk_hex,
        &uid.to_string(),
        None,
    );
    wait_for_socket(&sock, &mut daemon.0, Duration::from_secs(5)).await;

    let wal_before = std::fs::read(&wal_path).unwrap_or_default();

    let client = EvidentialDaemonClient::new(&sock, &daemon_pk_hex).unwrap();
    let env = sample_envelope(b"rollback-rec", b"must-not-commit", vec![]);
    let resp = client.append_evidence(env.clone()).await.unwrap();
    assert!(!resp.ok);
    assert_eq!(resp.code, CODE_ANCHOR_FAILED_WAL_ROLLED_BACK);
    assert_eq!(resp.mmr_len, 0);
    assert_eq!(resp.wal_len, 0);

    // WAL em disco deve permanecer byte a byte inalterado após falha na âncora.
    let wal_after = std::fs::read(&wal_path).unwrap_or_default();
    assert_eq!(
        wal_before, wal_after,
        "falha de ancoragem não pode deixar commit parcial no WAL"
    );

    // WormGraph não deve conter o registro rejeitado.
    let loaded = client
        .get_evidence(&env.record_hash.to_hex())
        .await
        .unwrap();
    assert!(loaded.ok);
    assert!(loaded.envelope.is_none());
    drop(daemon);

    // Agora testa commit válido seguido de reinicialização do daemon (replay durável do WAL).
    let good_anchor_ledger = tmp.path().join("good-anchor.ndjson");
    let sock2 = tmp.path().join("persist.sock");
    let mut daemon2 = spawn_daemon(
        &sock2,
        &wal_path,
        &good_anchor_ledger,
        &hex::encode(daemon_seed),
        &daemon_pk_hex,
        &hex::encode(anchor_seed),
        &anchor_pk_hex,
        &uid.to_string(),
        None,
    );
    wait_for_socket(&sock2, &mut daemon2.0, Duration::from_secs(5)).await;

    let client2 = EvidentialDaemonClient::new(&sock2, &daemon_pk_hex).unwrap();
    let committed = client2.append_evidence(env.clone()).await.unwrap();
    assert!(committed.ok);
    assert_eq!(committed.wal_len, 1);
    drop(daemon2);

    // Reinicia o daemon apontando para o mesmo WAL e confirma que o registro foi recarregado no WormGraph.
    let sock3 = tmp.path().join("restart.sock");
    let mut daemon3 = spawn_daemon(
        &sock3,
        &wal_path,
        &good_anchor_ledger,
        &hex::encode(daemon_seed),
        &daemon_pk_hex,
        &hex::encode(anchor_seed),
        &anchor_pk_hex,
        &uid.to_string(),
        None,
    );
    wait_for_socket(&sock3, &mut daemon3.0, Duration::from_secs(5)).await;

    let client3 = EvidentialDaemonClient::new(&sock3, &daemon_pk_hex).unwrap();
    let replayed = client3
        .get_evidence(&env.record_hash.to_hex())
        .await
        .unwrap();
    assert!(replayed.ok);
    assert_eq!(replayed.envelope, Some(env));
    assert_eq!(replayed.mmr_len, 1);
    assert_eq!(replayed.wal_len, 1);
}

struct ForgeableZeroAnchor {
    anchor_pk_hex: String,
}

#[async_trait]
impl EvidenceAnchor for ForgeableZeroAnchor {
    async fn anchor_commitment(
        &self,
        commitment: &AnchorCommitment,
    ) -> Result<AnchorProof, EvidentialError> {
        Ok(AnchorProof {
            anchor_id: "forged-stub-anchor".into(),
            record_hash_hex: commitment.record_hash.to_hex(),
            mmr_root_hex: commitment.prospective_mmr_root.to_hex(),
            leaf_count: commitment.prospective_leaf_count,
            proof_digest_hex: "0".repeat(64),
            authority_public_key_hex: self.anchor_pk_hex.clone(),
            fips204_context_hex: hex::encode(
                arkhe_evidential_daemon::protocol::FIPS204_ANCHOR_CONTEXT,
            ),
            authority_signature_hex: "0".repeat(64),
        })
    }
}

#[tokio::test]
async fn default_build_rejects_forgeable_zero_or_unverified_anchor_proof() {
    let tmp = TempDir::new().unwrap();
    let wal_path = tmp.path().join("forged-wal.ndjson");
    let uid = current_uid();
    let pid = std::process::id() as i32;

    let daemon_seed = [0x71u8; 32];
    let anchor_pk_hex = ml_dsa_65_pk_hex_for_seed([0x72u8; 32]);
    let signer = Arc::new(MlDsa65DaemonSigner::from_seed_hex(&hex::encode(daemon_seed)).unwrap());
    let policy = EvidentialPeerPolicy::new(vec![uid], Some(vec![pid])).unwrap();
    let forged_anchor = Arc::new(ForgeableZeroAnchor {
        anchor_pk_hex: anchor_pk_hex.clone(),
    });

    let engine =
        EvidentialDaemonEngine::open(&wal_path, policy, signer, forged_anchor, anchor_pk_hex)
            .await
            .unwrap();

    let wal_before = std::fs::read(&wal_path).unwrap_or_default();
    let env = sample_envelope(b"forged-rec", b"forged-payload", vec![]);
    let resp = engine
        .handle_command(
            EvidentialPeerCredentials {
                uid,
                gid: uid,
                pid: Some(pid),
            },
            EvidentialIpcCommand::AppendEvidence { envelope: env },
        )
        .await;

    assert!(!resp.ok);
    assert_eq!(resp.code, CODE_ANCHOR_FAILED_WAL_ROLLED_BACK);
    assert_eq!(resp.mmr_len, 0);
    assert_eq!(resp.wal_len, 0);
    let wal_after = std::fs::read(&wal_path).unwrap_or_default();
    assert_eq!(wal_before, wal_after);
}

struct DelayedSignedAnchor {
    inner: arkhe_evidential_daemon::FileLedgerEvidenceAnchor,
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl EvidenceAnchor for DelayedSignedAnchor {
    async fn anchor_commitment(
        &self,
        commitment: &AnchorCommitment,
    ) -> Result<AnchorProof, EvidentialError> {
        self.started.notify_one();
        self.release.notified().await;
        self.inner.anchor_commitment(commitment).await
    }
}

#[tokio::test]
async fn evidential_daemon_drains_inflight_append_and_times_out_idle_peer() {
    use tokio::io::AsyncReadExt;
    use tokio::net::UnixStream;

    let tmp = TempDir::new().unwrap();
    let wal_path = tmp.path().join("drain-wal.sqlite");
    let sock = tmp.path().join("drain.sock");
    let uid = current_uid();
    let pid = std::process::id() as i32;

    let daemon_seed = [0x81u8; 32];
    let anchor_seed = [0x82u8; 32];
    let daemon_pk_hex = ml_dsa_65_pk_hex_for_seed(daemon_seed);
    let anchor_pk_hex = ml_dsa_65_pk_hex_for_seed(anchor_seed);

    let daemon_signer =
        Arc::new(MlDsa65DaemonSigner::from_seed_hex(&hex::encode(daemon_seed)).unwrap());
    let anchor_signer = MlDsa65DaemonSigner::from_seed_hex(&hex::encode(anchor_seed)).unwrap();
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let anchor_ledger = tmp.path().join("drain-anchor.ndjson");
    let anchor = Arc::new(DelayedSignedAnchor {
        inner: arkhe_evidential_daemon::FileLedgerEvidenceAnchor::new(
            "delayed-drain-anchor",
            &anchor_ledger,
            anchor_signer,
        ),
        started: Arc::clone(&started),
        release: Arc::clone(&release),
    });

    let policy = EvidentialPeerPolicy::new(vec![uid], Some(vec![pid])).unwrap();
    let engine = Arc::new(
        EvidentialDaemonEngine::open(&wal_path, policy, daemon_signer, anchor, anchor_pk_hex)
            .await
            .unwrap(),
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let server_handle = arkhe_evidential_daemon::serve_unix_socket(
        &sock,
        engine,
        shutdown_rx,
        Duration::from_millis(120),
        Duration::from_secs(2),
    )
    .await
    .unwrap();

    // 1. Idle peer sends nothing -> server closes the connection on read timeout.
    let mut idle_peer = UnixStream::connect(&sock).await.unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(1), idle_peer.read(&mut buf))
        .await
        .expect("idle peer must be closed on read timeout, not hang forever")
        .expect("read from idle peer");
    assert_eq!(n, 0, "idle peer must observe EOF after read timeout");

    // 2. Start an in-flight append, signal shutdown while anchor is in progress, then release ->
    //    server drains the in-flight append cleanly before exiting.
    let client = EvidentialDaemonClient::new(&sock, &daemon_pk_hex).unwrap();
    let env = sample_envelope(b"drain-rec-1", b"drain-payload", vec![]);
    let append_task = tokio::spawn(async move { client.append_evidence(env).await });

    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .expect("append must reach anchor_commitment");

    let _ = shutdown_tx.send(true);
    // Give the accept loop a moment to observe shutdown before releasing the anchor.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !server_handle.is_finished(),
        "server_handle must wait for in-flight append to drain instead of exiting immediately"
    );

    release.notify_one();

    let resp = tokio::time::timeout(Duration::from_secs(2), append_task)
        .await
        .expect("in-flight append must finish during drain")
        .expect("append task join")
        .expect("in-flight append must return valid response");
    assert!(resp.ok);
    assert_eq!(resp.code, CODE_OK);
    assert_eq!(resp.wal_len, 1);

    tokio::time::timeout(Duration::from_secs(2), server_handle)
        .await
        .expect("serve_unix_socket must exit cleanly after draining")
        .expect("server_handle join");
    assert!(
        !sock.exists(),
        "socket evidencial deve ser removido após drenagem"
    );
}

#[tokio::test]
async fn out_of_process_daemon_recovers_from_uncommitted_sqlite_wal_frame() {
    let tmp = TempDir::new().unwrap();
    let uid = current_uid();

    let daemon_seed = [0x81u8; 32];
    let daemon_pk_hex = ml_dsa_65_pk_hex_for_seed(daemon_seed);
    let anchor_seed = [0x82u8; 32];
    let anchor_pk_hex = ml_dsa_65_pk_hex_for_seed(anchor_seed);

    let wal_path = tmp.path().join("recovery-wal.sqlite");
    let anchor_ledger = tmp.path().join("recovery-anchor.ndjson");
    let sock1 = tmp.path().join("recovery-1.sock");

    let mut daemon1 = spawn_daemon(
        &sock1,
        &wal_path,
        &anchor_ledger,
        &hex::encode(daemon_seed),
        &daemon_pk_hex,
        &hex::encode(anchor_seed),
        &anchor_pk_hex,
        &uid.to_string(),
        None,
    );
    wait_for_socket(&sock1, &mut daemon1.0, Duration::from_secs(5)).await;

    let client1 = EvidentialDaemonClient::new(&sock1, &daemon_pk_hex).unwrap();
    let env1 = sample_envelope(b"wal-rec-1", b"committed-payload-1", vec![]);
    let env2 = sample_envelope(b"wal-rec-2", b"committed-payload-2", vec![env1.record_hash]);

    let r1 = client1.append_evidence(env1.clone()).await.unwrap();
    assert!(r1.ok);
    assert_eq!(r1.wal_len, 1);

    let r2 = client1.append_evidence(env2.clone()).await.unwrap();
    assert!(r2.ok);
    assert_eq!(r2.wal_len, 2);
    let committed_root = r2.mmr_root_hex.clone();

    // Confirma que o arquivo WAL é SQLite 3 (e não NDJSON legado).
    let header = std::fs::read(&wal_path).unwrap();
    assert!(
        header.starts_with(b"SQLite format 3\0"),
        "WAL deve utilizar formato SQLite 3"
    );

    // Encerra abruptamente com SIGKILL para preservar o arquivo lateral `-wal` sem checkpoint de fechamento.
    daemon1.0.kill().expect("enviar SIGKILL ao daemon");
    let _ = daemon1.0.wait();

    // Injeta um frame final truncado / não comprometido no arquivo `-wal` simulando queda de energia.
    let wal_sidecar = PathBuf::from(format!("{}-wal", wal_path.display()));
    let mut sidecar_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&wal_sidecar)
        .expect("abrir arquivo -wal lateral");
    sidecar_file
        .write_all(&[0xA5u8; 512])
        .and_then(|_| sidecar_file.sync_all())
        .expect("injetar frame truncado no -wal");
    drop(sidecar_file);

    // Reinicia o daemon sobre o mesmo WAL SQLite: deve descartar o frame não comprometido e preservar env1/env2.
    let sock2 = tmp.path().join("recovery-2.sock");
    let mut daemon2 = spawn_daemon(
        &sock2,
        &wal_path,
        &anchor_ledger,
        &hex::encode(daemon_seed),
        &daemon_pk_hex,
        &hex::encode(anchor_seed),
        &anchor_pk_hex,
        &uid.to_string(),
        None,
    );
    wait_for_socket(&sock2, &mut daemon2.0, Duration::from_secs(5)).await;

    let client2 = EvidentialDaemonClient::new(&sock2, &daemon_pk_hex).unwrap();
    let status = client2.status().await.unwrap();
    assert!(status.ok);
    assert_eq!(status.mmr_len, 2);
    assert_eq!(status.wal_len, 2);
    assert_eq!(status.mmr_root_hex, committed_root);

    let got1 = client2
        .get_evidence(&env1.record_hash.to_hex())
        .await
        .unwrap();
    assert_eq!(got1.envelope, Some(env1));
    let got2 = client2
        .get_evidence(&env2.record_hash.to_hex())
        .await
        .unwrap();
    assert_eq!(got2.envelope, Some(env2.clone()));

    // Novo append após recuperação deve funcionar normalmente.
    let env3 = sample_envelope(
        b"wal-rec-3",
        b"post-recovery-payload",
        vec![env2.record_hash],
    );
    let r3 = client2.append_evidence(env3).await.unwrap();
    assert!(r3.ok);
    assert_eq!(r3.mmr_len, 3);
    assert_eq!(r3.wal_len, 3);
}

#[tokio::test]
async fn out_of_process_daemon_reconciles_orphaned_anchor_on_restart() {
    let tmp = TempDir::new().unwrap();
    let uid = current_uid();

    let daemon_seed = [0x83u8; 32];
    let daemon_pk_hex = ml_dsa_65_pk_hex_for_seed(daemon_seed);
    let anchor_seed = [0x84u8; 32];
    let anchor_pk_hex = ml_dsa_65_pk_hex_for_seed(anchor_seed);

    let wal_path = tmp.path().join("reconcile-wal.sqlite");
    let anchor_ledger = tmp.path().join("reconcile-anchor.ndjson");
    let sock1 = tmp.path().join("reconcile-1.sock");

    let mut daemon1 = spawn_daemon(
        &sock1,
        &wal_path,
        &anchor_ledger,
        &hex::encode(daemon_seed),
        &daemon_pk_hex,
        &hex::encode(anchor_seed),
        &anchor_pk_hex,
        &uid.to_string(),
        None,
    );
    wait_for_socket(&sock1, &mut daemon1.0, Duration::from_secs(5)).await;

    let client1 = EvidentialDaemonClient::new(&sock1, &daemon_pk_hex).unwrap();
    let env1 = sample_envelope(b"anchor-rec-1", b"committed-1", vec![]);
    let r1 = client1.append_evidence(env1.clone()).await.unwrap();
    assert!(r1.ok);
    assert_eq!(r1.wal_len, 1);
    drop(daemon1);

    // Simula queda após persistência da âncora e antes do `tx.commit()` no SQLite WAL.
    let env_orphan = sample_envelope(
        b"anchor-orphan-2",
        b"never-committed-to-wal",
        vec![env1.record_hash],
    );
    let anchor_signer = MlDsa65DaemonSigner::from_seed_hex_with_pinned_pk(
        &hex::encode(anchor_seed),
        &anchor_pk_hex,
    )
    .unwrap();
    let anchor =
        FileLedgerEvidenceAnchor::new("arkhe-evidential-anchor-v1", &anchor_ledger, anchor_signer);
    let orphan_commitment = AnchorCommitment {
        record_hash: env_orphan.record_hash,
        prospective_mmr_root: Digest32::blake3(b"arkhe:test:orphan-root\0", b"leaf-2"),
        prospective_leaf_count: 2,
        wal_sequence: 2,
    };
    anchor
        .anchor_commitment(&orphan_commitment)
        .await
        .expect("gravar âncora órfã simulada");

    let before_lines: Vec<String> = std::fs::read_to_string(&anchor_ledger)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(String::from)
        .collect();
    assert_eq!(
        before_lines.len(),
        2,
        "ledger da âncora deve conter 1 comprometida + 1 órfã antes do reinício"
    );

    // Reinicia o daemon: deve reconciliar e remover a âncora órfã contra o topo do SQLite WAL.
    let sock2 = tmp.path().join("reconcile-2.sock");
    let mut daemon2 = spawn_daemon(
        &sock2,
        &wal_path,
        &anchor_ledger,
        &hex::encode(daemon_seed),
        &daemon_pk_hex,
        &hex::encode(anchor_seed),
        &anchor_pk_hex,
        &uid.to_string(),
        None,
    );
    wait_for_socket(&sock2, &mut daemon2.0, Duration::from_secs(5)).await;

    let after_reconcile_lines: Vec<String> = std::fs::read_to_string(&anchor_ledger)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(String::from)
        .collect();
    assert_eq!(
        after_reconcile_lines.len(),
        1,
        "reconciliação na inicialização deve remover o registro de âncora órfão"
    );
    assert!(
        after_reconcile_lines[0].contains(&env1.record_hash.to_hex()),
        "âncora comprometida deve ser preservada"
    );
    assert!(
        !after_reconcile_lines[0].contains(&env_orphan.record_hash.to_hex()),
        "âncora órfã não pode permanecer no ledger após reconciliação"
    );

    let client2 = EvidentialDaemonClient::new(&sock2, &daemon_pk_hex).unwrap();
    let orphan_lookup = client2
        .get_evidence(&env_orphan.record_hash.to_hex())
        .await
        .unwrap();
    assert!(orphan_lookup.ok);
    assert!(orphan_lookup.envelope.is_none());

    // Novo append após reconciliação deve confirmar normalmente.
    let env2 = sample_envelope(
        b"anchor-rec-2",
        b"committed-after-reconcile",
        vec![env1.record_hash],
    );
    let r2 = client2.append_evidence(env2.clone()).await.unwrap();
    assert!(r2.ok);
    assert_eq!(r2.wal_len, 2);
    assert_eq!(r2.mmr_len, 2);

    let final_lines: Vec<String> = std::fs::read_to_string(&anchor_ledger)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(String::from)
        .collect();
    assert_eq!(final_lines.len(), 2);
    assert!(final_lines[1].contains(&env2.record_hash.to_hex()));
}

#[tokio::test]
async fn out_of_process_daemon_survives_sigkill_and_replays_committed_entries() {
    let tmp = TempDir::new().unwrap();
    let uid = current_uid();

    let daemon_seed = [0x85u8; 32];
    let daemon_pk_hex = ml_dsa_65_pk_hex_for_seed(daemon_seed);
    let anchor_seed = [0x86u8; 32];
    let anchor_pk_hex = ml_dsa_65_pk_hex_for_seed(anchor_seed);

    let wal_path = tmp.path().join("sigkill-wal.sqlite");
    let anchor_ledger = tmp.path().join("sigkill-anchor.ndjson");
    let sock1 = tmp.path().join("sigkill-1.sock");

    let mut daemon1 = spawn_daemon(
        &sock1,
        &wal_path,
        &anchor_ledger,
        &hex::encode(daemon_seed),
        &daemon_pk_hex,
        &hex::encode(anchor_seed),
        &anchor_pk_hex,
        &uid.to_string(),
        None,
    );
    wait_for_socket(&sock1, &mut daemon1.0, Duration::from_secs(5)).await;

    let client1 = EvidentialDaemonClient::new(&sock1, &daemon_pk_hex).unwrap();
    let env1 = sample_envelope(b"sigkill-1", b"payload-1", vec![]);
    let env2 = sample_envelope(b"sigkill-2", b"payload-2", vec![env1.record_hash]);
    let env3 = sample_envelope(b"sigkill-3", b"payload-3", vec![env2.record_hash]);

    let r1 = client1.append_evidence(env1.clone()).await.unwrap();
    let r2 = client1.append_evidence(env2.clone()).await.unwrap();
    let r3 = client1.append_evidence(env3.clone()).await.unwrap();
    assert!(r1.ok && r2.ok && r3.ok);
    assert_eq!(r3.wal_len, 3);
    assert_eq!(r3.mmr_len, 3);
    let expected_root = r3.mmr_root_hex.clone();

    // Envia SIGKILL real ao processo do daemon.
    let child_pid = i32::try_from(daemon1.0.id()).expect("pid válido");
    // SAFETY: `kill(pid, SIGKILL)` é chamada POSIX válida sobre processo filho pertencente a este teste.
    #[allow(unsafe_code)]
    let rc = unsafe { libc::kill(child_pid, libc::SIGKILL) };
    assert_eq!(rc, 0, "envio de SIGKILL deve ter sucesso");
    let exit_status = daemon1.0.wait().expect("aguardar encerramento por SIGKILL");
    assert_eq!(exit_status.signal(), Some(libc::SIGKILL));

    // Reinicia o daemon sobre o mesmo caminho WAL e verifica replay idêntico.
    let sock2 = tmp.path().join("sigkill-2.sock");
    let mut daemon2 = spawn_daemon(
        &sock2,
        &wal_path,
        &anchor_ledger,
        &hex::encode(daemon_seed),
        &daemon_pk_hex,
        &hex::encode(anchor_seed),
        &anchor_pk_hex,
        &uid.to_string(),
        None,
    );
    wait_for_socket(&sock2, &mut daemon2.0, Duration::from_secs(5)).await;

    let client2 = EvidentialDaemonClient::new(&sock2, &daemon_pk_hex).unwrap();
    let status = client2.status().await.unwrap();
    assert!(status.ok);
    assert_eq!(status.mmr_len, 3);
    assert_eq!(status.wal_len, 3);
    assert_eq!(status.mmr_root_hex, expected_root);

    for (env, expected_receipt) in [
        (&env1, r1.receipt),
        (&env2, r2.receipt),
        (&env3, r3.receipt),
    ] {
        let loaded = client2
            .get_evidence(&env.record_hash.to_hex())
            .await
            .unwrap();
        assert!(loaded.ok);
        assert_eq!(loaded.envelope.as_ref(), Some(env));
        assert_eq!(loaded.receipt, expected_receipt);
    }

    let env4 = sample_envelope(b"sigkill-4", b"payload-4", vec![env3.record_hash]);
    let r4 = client2.append_evidence(env4).await.unwrap();
    assert!(r4.ok);
    assert_eq!(r4.mmr_len, 4);
    assert_eq!(r4.wal_len, 4);
}

#[test]
fn out_of_process_daemon_fails_closed_on_legacy_ndjson_wal_with_pt_br_diagnostic() {
    let bin = env!("CARGO_BIN_EXE_arkhe-evidential-daemon");
    let tmp = TempDir::new().unwrap();
    let sock = tmp.path().join("legacy.sock");
    let legacy_wal = tmp.path().join("legacy-wal.ndjson");
    let anchor = tmp.path().join("legacy-anchor.ndjson");

    std::fs::write(
        &legacy_wal,
        "{\"wal_sequence\":1,\"envelope\":{},\"anchor_proof\":{},\"receipt\":{}}\n",
    )
    .unwrap();

    let daemon_seed = [0x87u8; 32];
    let daemon_pk_hex = ml_dsa_65_pk_hex_for_seed(daemon_seed);
    let anchor_seed = [0x88u8; 32];
    let anchor_pk_hex = ml_dsa_65_pk_hex_for_seed(anchor_seed);

    let output = Command::new(bin)
        .arg("--socket")
        .arg(&sock)
        .arg("--wal-path")
        .arg(&legacy_wal)
        .arg("--anchor-ledger-path")
        .arg(&anchor)
        .arg("--signing-key-seed-hex")
        .arg(hex::encode(daemon_seed))
        .arg("--pinned-public-key-hex")
        .arg(&daemon_pk_hex)
        .arg("--anchor-signing-key-seed-hex")
        .arg(hex::encode(anchor_seed))
        .arg("--pinned-anchor-public-key-hex")
        .arg(&anchor_pk_hex)
        .arg("--allowed-uids")
        .arg(current_uid().to_string())
        .output()
        .expect("executar daemon contra WAL NDJSON legado");

    assert!(
        !output.status.success(),
        "daemon deve falhar fechado ao abrir arquivo WAL NDJSON legado"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("NDJSON") && stderr.contains("SQLite") && stderr.contains("--wal-path"),
        "diagnóstico pt-BR deve orientar migração ou uso de --wal-path SQLite, obtido: {stderr}"
    );
}

struct ToggleableMlDsa65Anchor {
    anchor_id: String,
    authority_signer: MlDsa65DaemonSigner,
    fail_next: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl EvidenceAnchor for ToggleableMlDsa65Anchor {
    async fn anchor_commitment(
        &self,
        commitment: &AnchorCommitment,
    ) -> Result<AnchorProof, EvidentialError> {
        if self.fail_next.load(std::sync::atomic::Ordering::Acquire) {
            return Err(EvidentialError::AnchorFailed(
                "falha simulada da âncora para verificação de rollback".into(),
            ));
        }
        let proof_digest = AnchorProof::expected_proof_digest(commitment, &self.anchor_id);
        let mut proof = AnchorProof {
            anchor_id: self.anchor_id.clone(),
            record_hash_hex: commitment.record_hash.to_hex(),
            mmr_root_hex: commitment.prospective_mmr_root.to_hex(),
            leaf_count: commitment.prospective_leaf_count,
            proof_digest_hex: proof_digest.to_hex(),
            authority_public_key_hex:
                arkhe_evidential_daemon::protocol::DaemonReceiptSigner::public_key_hex(
                    &self.authority_signer,
                ),
            fips204_context_hex: hex::encode(
                arkhe_evidential_daemon::protocol::FIPS204_ANCHOR_CONTEXT,
            ),
            authority_signature_hex: String::new(),
        };
        let payload = proof.signing_payload();
        proof.authority_signature_hex = self.authority_signer.sign_raw_with_context(
            &payload,
            arkhe_evidential_daemon::protocol::FIPS204_ANCHOR_CONTEXT,
        )?;
        Ok(proof)
    }
}

#[tokio::test]
async fn evidential_daemon_o1_wal_len_and_incremental_mmr_parity() {
    use arkhe_evidential_daemon::protocol::{EvidentialWalStore, WalEntry};
    use arkhe_evidential_daemon::SqliteEvidentialWal;
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp = TempDir::new().unwrap();
    let wal_path = tmp.path().join("o1-wal-parity.sqlite");
    let uid = current_uid();
    let pid = std::process::id() as i32;
    let creds = EvidentialPeerCredentials {
        uid,
        gid: uid,
        pid: Some(pid),
    };

    let daemon_seed = [0x81u8; 32];
    let anchor_seed = [0x82u8; 32];
    let anchor_signer = MlDsa65DaemonSigner::from_seed_hex(&hex::encode(anchor_seed)).unwrap();
    let anchor_pk_hex =
        arkhe_evidential_daemon::protocol::DaemonReceiptSigner::public_key_hex(&anchor_signer);
    let daemon_signer =
        Arc::new(MlDsa65DaemonSigner::from_seed_hex(&hex::encode(daemon_seed)).unwrap());
    let policy = EvidentialPeerPolicy::new(vec![uid], Some(vec![pid])).unwrap();
    let anchor = Arc::new(ToggleableMlDsa65Anchor {
        anchor_id: "toggleable-mldsa65-anchor".into(),
        authority_signer: anchor_signer,
        fail_next: AtomicBool::new(false),
    });

    let engine = EvidentialDaemonEngine::open(
        &wal_path,
        policy.clone(),
        Arc::clone(&daemon_signer)
            as Arc<dyn arkhe_evidential_daemon::protocol::DaemonReceiptSigner>,
        Arc::clone(&anchor) as Arc<dyn EvidenceAnchor>,
        anchor_pk_hex.clone(),
    )
    .await
    .unwrap();

    // Exatamente 1 varredura completa na inicialização.
    assert_eq!(
        engine.wal_full_scan_count(),
        1,
        "inicialização deve ler o WAL exatamente uma vez"
    );

    // Status, Health e GetEvidence não podem disparar novas varreduras no WAL.
    let status = engine
        .handle_command(creds, EvidentialIpcCommand::Status)
        .await;
    assert!(status.ok);
    assert_eq!(status.wal_len, 0);
    assert_eq!(status.mmr_len, 0);
    assert_eq!(engine.wal_full_scan_count(), 1);

    let health = engine
        .handle_command(creds, EvidentialIpcCommand::Health)
        .await;
    assert!(health.ok);
    assert_eq!(health.wal_len, 0);
    assert_eq!(engine.wal_full_scan_count(), 1);

    let missing = engine
        .handle_command(
            creds,
            EvidentialIpcCommand::GetEvidence {
                record_hash_hex: Digest32([0xAA; 32]).to_hex(),
            },
        )
        .await;
    assert!(missing.ok);
    assert!(missing.envelope.is_none());
    assert_eq!(engine.wal_full_scan_count(), 1);

    // 512 appends sequenciais com paridade bit a bit contra arkhe_wormgraph::regenerate::rebuild.
    let total_appends: usize = 512;
    let mut hashes = Vec::with_capacity(total_appends + 1);
    let mut last_root_hex = String::new();
    let mut last_envelope = None;

    for i in 1..=total_appends {
        let tag = format!("o1-rec-{i}");
        let payload = format!("o1-payload-{i}");
        let parents = hashes.last().copied().into_iter().collect();
        let env = sample_envelope(tag.as_bytes(), payload.as_bytes(), parents);

        let resp = engine
            .handle_command(
                creds,
                EvidentialIpcCommand::AppendEvidence {
                    envelope: env.clone(),
                },
            )
            .await;
        assert!(resp.ok, "append {i} falhou: {:?}", resp.error);
        assert_eq!(resp.code, CODE_OK);
        assert_eq!(resp.mmr_len, i);
        assert_eq!(resp.wal_len, i as u64);
        assert_eq!(
            engine.wal_full_scan_count(),
            1,
            "AppendEvidence #{i} não pode disparar releitura completa do WAL"
        );

        let receipt = resp.receipt.expect("receipt obrigatório");
        assert_eq!(receipt.wal_sequence, i as u64);
        assert_eq!(receipt.mmr_leaf_count, i as u64);
        assert_eq!(receipt.mmr_root_hex, resp.mmr_root_hex);

        hashes.push(env.record_hash);

        let check_rebuild = i <= 64
            || i == total_appends
            || i.is_power_of_two()
            || (i + 1).is_power_of_two()
            || (i > 1 && (i - 1).is_power_of_two());
        if check_rebuild {
            let rebuilt = arkhe_wormgraph::regenerate::rebuild(&hashes).unwrap();
            assert_eq!(
                resp.mmr_root_hex,
                rebuilt.root.to_hex(),
                "divergência de raiz MMR em leaf_count={i}"
            );
            assert_eq!(resp.mmr_len as u64, rebuilt.leaf_count);
        }

        last_root_hex = resp.mmr_root_hex;
        last_envelope = Some(env);
    }

    // Consultas após 512 registros permanecem O(1) sem reler o WAL.
    let status_after = engine
        .handle_command(creds, EvidentialIpcCommand::Status)
        .await;
    assert!(status_after.ok);
    assert_eq!(status_after.wal_len, total_appends as u64);
    assert_eq!(status_after.mmr_len, total_appends);
    assert_eq!(status_after.mmr_root_hex, last_root_hex);
    assert_eq!(engine.wal_full_scan_count(), 1);

    let last_env = last_envelope.unwrap();
    let fetched = engine
        .handle_command(
            creds,
            EvidentialIpcCommand::GetEvidence {
                record_hash_hex: last_env.record_hash.to_hex(),
            },
        )
        .await;
    assert!(fetched.ok);
    assert_eq!(fetched.envelope, Some(last_env.clone()));
    assert_eq!(fetched.wal_len, total_appends as u64);
    assert_eq!(engine.wal_full_scan_count(), 1);

    // Falha na âncora mantém WAL em disco, entry_count e picos do WormGraph intactos.
    let wal_bytes_before = std::fs::read(&wal_path).unwrap();
    anchor.fail_next.store(true, Ordering::Release);
    let failed_env = sample_envelope(b"o1-rec-fail", b"must-rollback", vec![last_env.record_hash]);
    let failed_resp = engine
        .handle_command(
            creds,
            EvidentialIpcCommand::AppendEvidence {
                envelope: failed_env.clone(),
            },
        )
        .await;
    assert!(!failed_resp.ok);
    assert_eq!(failed_resp.code, CODE_ANCHOR_FAILED_WAL_ROLLED_BACK);
    assert_eq!(failed_resp.mmr_len, total_appends);
    assert_eq!(failed_resp.wal_len, total_appends as u64);
    assert_eq!(failed_resp.mmr_root_hex, last_root_hex);
    assert_eq!(engine.wal_full_scan_count(), 1);
    assert_eq!(std::fs::read(&wal_path).unwrap(), wal_bytes_before);

    // Reabilita a âncora e confirma continuação exata no registro 513.
    anchor.fail_next.store(false, Ordering::Release);
    let ok_513 = engine
        .handle_command(
            creds,
            EvidentialIpcCommand::AppendEvidence {
                envelope: failed_env.clone(),
            },
        )
        .await;
    assert!(ok_513.ok);
    assert_eq!(ok_513.mmr_len, total_appends + 1);
    assert_eq!(ok_513.wal_len, (total_appends + 1) as u64);
    assert_eq!(engine.wal_full_scan_count(), 1);
    hashes.push(failed_env.record_hash);
    let rebuilt_513 = arkhe_wormgraph::regenerate::rebuild(&hashes).unwrap();
    assert_eq!(ok_513.mmr_root_hex, rebuilt_513.root.to_hex());

    drop(engine);

    // Reinicialização sobre o mesmo WAL faz exatamente 1 varredura e restaura contagem e raiz exatas.
    let reopened =
        EvidentialDaemonEngine::open(&wal_path, policy, daemon_signer, anchor, anchor_pk_hex)
            .await
            .unwrap();
    assert_eq!(
        reopened.wal_full_scan_count(),
        1,
        "reinicialização deve varrer o WAL exatamente uma vez"
    );
    let reopened_status = reopened
        .handle_command(creds, EvidentialIpcCommand::Status)
        .await;
    assert!(reopened_status.ok);
    assert_eq!(reopened_status.mmr_len, total_appends + 1);
    assert_eq!(reopened_status.wal_len, (total_appends + 1) as u64);
    assert_eq!(reopened_status.mmr_root_hex, rebuilt_513.root.to_hex());
    assert_eq!(reopened.wal_full_scan_count(), 1);
    drop(reopened);

    // Verifica diretamente que SqliteEvidentialWal não incrementa entry_count quando append_atomic falha.
    let direct_wal = SqliteEvidentialWal::open(&wal_path).unwrap();
    let initial_scans = direct_wal.full_scan_count();
    assert_eq!(direct_wal.len().unwrap(), (total_appends + 1) as u64);
    assert_eq!(direct_wal.full_scan_count(), initial_scans);

    let last_persisted: WalEntry = direct_wal.load_entries().unwrap().pop().unwrap();
    let scans_after_load = direct_wal.full_scan_count();
    let append_err = direct_wal.append_atomic(&last_persisted);
    assert!(
        append_err.is_err(),
        "append_atomic com sequência duplicada deve falhar"
    );
    assert_eq!(
        direct_wal.len().unwrap(),
        (total_appends + 1) as u64,
        "falha em append_atomic não pode incrementar entry_count"
    );
    assert_eq!(direct_wal.full_scan_count(), scans_after_load);
}

struct SlowBlockingFileAnchor {
    inner: FileLedgerEvidenceAnchor,
    block_duration: Duration,
    entered_blocking: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl EvidenceAnchor for SlowBlockingFileAnchor {
    async fn anchor_commitment(
        &self,
        commitment: &AnchorCommitment,
    ) -> Result<AnchorProof, EvidentialError> {
        self.entered_blocking.notify_waiters();
        // Bloqueio síncrono real de thread SO simulando fsync lento em disco.
        // Se executar em um worker Tokio de 1 thread, trava imediatamente consultas Status/Health.
        std::thread::sleep(self.block_duration);
        self.inner.anchor_commitment(commitment).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn daemon_offloads_wal_and_anchor_io_without_stalling_status_queries() {
    use arkhe_evidential_daemon::SqliteEvidentialWal;

    let tmp = TempDir::new().unwrap();
    let wal_path = tmp.path().join("offload-wal.sqlite");
    let anchor_ledger = tmp.path().join("offload-anchor.ndjson");
    let sock = tmp.path().join("offload.sock");
    let uid = current_uid();
    let pid = std::process::id() as i32;

    let daemon_seed = [0x91u8; 32];
    let anchor_seed = [0x92u8; 32];
    let daemon_pk_hex = ml_dsa_65_pk_hex_for_seed(daemon_seed);
    let anchor_pk_hex = ml_dsa_65_pk_hex_for_seed(anchor_seed);

    let daemon_signer =
        Arc::new(MlDsa65DaemonSigner::from_seed_hex(&hex::encode(daemon_seed)).unwrap());
    let anchor_signer = MlDsa65DaemonSigner::from_seed_hex(&hex::encode(anchor_seed)).unwrap();
    let entered_blocking = Arc::new(tokio::sync::Notify::new());
    let block_duration = Duration::from_millis(120);

    let anchor = Arc::new(SlowBlockingFileAnchor {
        inner: FileLedgerEvidenceAnchor::new(
            "slow-blocking-file-anchor",
            &anchor_ledger,
            anchor_signer,
        ),
        block_duration,
        entered_blocking: Arc::clone(&entered_blocking),
    });

    let policy = EvidentialPeerPolicy::new(vec![uid], Some(vec![pid])).unwrap();
    let engine = Arc::new(
        EvidentialDaemonEngine::open(&wal_path, policy, daemon_signer, anchor, anchor_pk_hex)
            .await
            .unwrap(),
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let server_handle = arkhe_evidential_daemon::serve_unix_socket(
        &sock,
        engine,
        shutdown_rx,
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    // Dispara escritas concorrentes que bloqueiam a thread de persistência por 120ms cada.
    let total_writes: usize = 6;
    let mut write_tasks = Vec::with_capacity(total_writes);
    for idx in 1..=total_writes {
        let client = EvidentialDaemonClient::new(&sock, &daemon_pk_hex).unwrap();
        let tag = format!("offload-rec-{idx}");
        let payload = format!("offload-payload-{idx}");
        let env = sample_envelope(tag.as_bytes(), payload.as_bytes(), vec![]);
        write_tasks.push(tokio::spawn(
            async move { client.append_evidence(env).await },
        ));
    }

    // Aguarda a primeira escrita entrar no trecho bloqueante do actor de persistência.
    tokio::time::timeout(Duration::from_secs(2), entered_blocking.notified())
        .await
        .expect("escrita concorrente deve atingir anchor_commitment");

    // Sob runtime Tokio de 1 worker, Status e Health concorrentes não podem atrasar >= block_duration.
    let probe_client = EvidentialDaemonClient::new(&sock, &daemon_pk_hex).unwrap();
    let max_allowed_probe_latency = Duration::from_millis(60);
    let mut prev_wal_len = 0u64;
    for probe_idx in 0..12 {
        let started = Instant::now();
        let resp = if probe_idx % 2 == 0 {
            probe_client.status().await.expect("consulta Status IPC")
        } else {
            probe_client.health().await.expect("consulta Health IPC")
        };
        let elapsed = started.elapsed();
        assert!(resp.ok, "Status/Health falhou sob carga: {:?}", resp.error);
        assert_eq!(resp.code, CODE_OK);
        assert!(
            elapsed < max_allowed_probe_latency,
            "Status/Health #{probe_idx} travou o worker Tokio único por {:?} (limite {:?}, bloqueio da âncora {:?})",
            elapsed,
            max_allowed_probe_latency,
            block_duration
        );
        assert!(
            resp.wal_len >= prev_wal_len,
            "wal_len observada regrediu de {prev_wal_len} para {}",
            resp.wal_len
        );
        prev_wal_len = resp.wal_len;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Coleta todas as escritas concorrentes e valida monotonicidade estrita de wal_sequence.
    let mut observed_sequences = Vec::with_capacity(total_writes);
    for task in write_tasks {
        let resp = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("escrita concorrente não pode expirar")
            .expect("join da tarefa de escrita")
            .expect("resposta IPC de AppendEvidence");
        assert!(resp.ok, "AppendEvidence falhou: {:?}", resp.error);
        assert_eq!(resp.code, CODE_OK);
        let receipt = resp.receipt.expect("recibo ML-DSA-65 obrigatório");
        assert_eq!(receipt.wal_sequence, receipt.mmr_leaf_count);
        observed_sequences.push(receipt.wal_sequence);
    }

    observed_sequences.sort_unstable();
    let expected_sequences: Vec<u64> = (1..=(total_writes as u64)).collect();
    assert_eq!(
        observed_sequences, expected_sequences,
        "wal_sequence deve permanecer estritamente monotônica e contígua sob escritas concorrentes"
    );

    let final_status = probe_client.status().await.unwrap();
    assert!(final_status.ok);
    assert_eq!(final_status.mmr_len, total_writes);
    assert_eq!(final_status.wal_len, total_writes as u64);

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), server_handle)
        .await
        .expect("servidor deve drenar e encerrar")
        .expect("server_handle join");

    // Confirma durabilidade e monotonicidade estrita no arquivo SQLite WAL e no ledger de âncora.
    let (_wal, persisted_entries) = SqliteEvidentialWal::open_and_load(&wal_path).unwrap();
    let persisted_sequences: Vec<u64> = persisted_entries.iter().map(|e| e.wal_sequence).collect();
    assert_eq!(
        persisted_sequences, expected_sequences,
        "WAL SQLite persistido deve preservar wal_sequence estritamente monotônica"
    );

    let anchor_lines: Vec<String> = std::fs::read_to_string(&anchor_ledger)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(String::from)
        .collect();
    assert_eq!(
        anchor_lines.len(),
        total_writes,
        "ledger de âncora deve persistir todas as provas comprometidas"
    );
}

#[tokio::test]
async fn daemon_offloads_wal_lock_and_fifo_anchor_with_write_backpressure() {
    use arkhe_evidential_daemon::protocol::CODE_WRITE_BACKPRESSURE;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::sync::mpsc;

    let tmp = TempDir::new().unwrap();
    let uid = current_uid();
    let pid = std::process::id() as i32;
    let creds = EvidentialPeerCredentials {
        uid,
        gid: uid,
        pid: Some(pid),
    };

    let daemon_seed = [0x91u8; 32];
    let anchor_seed = [0x92u8; 32];
    let anchor_signer = MlDsa65DaemonSigner::from_seed_hex(&hex::encode(anchor_seed)).unwrap();
    let anchor_pk_hex =
        arkhe_evidential_daemon::protocol::DaemonReceiptSigner::public_key_hex(&anchor_signer);
    let daemon_signer =
        Arc::new(MlDsa65DaemonSigner::from_seed_hex(&hex::encode(daemon_seed)).unwrap());
    let daemon_pk_hex = arkhe_evidential_daemon::protocol::DaemonReceiptSigner::public_key_hex(
        daemon_signer.as_ref(),
    );
    let policy = EvidentialPeerPolicy::new(vec![uid], Some(vec![pid])).unwrap();

    // Parte 1: bloqueia o SQLite WAL externamente via `BEGIN IMMEDIATE` em outra conexão
    // enquanto o runtime Tokio single-thread (`current_thread`) atende `Status` sem travar
    // e rejeita em modo fail-closed escritas concorrentes acima de `max_pending_writes = 1`.
    let wal_path = tmp.path().join("offload-wal.sqlite");
    let anchor_ledger = tmp.path().join("offload-anchor.ndjson");
    let file_anchor = Arc::new(FileLedgerEvidenceAnchor::new(
        "offload-file-anchor",
        &anchor_ledger,
        anchor_signer,
    ));
    let engine = Arc::new(
        EvidentialDaemonEngine::open_with_max_pending_writes(
            &wal_path,
            policy.clone(),
            Arc::clone(&daemon_signer)
                as Arc<dyn arkhe_evidential_daemon::protocol::DaemonReceiptSigner>,
            file_anchor,
            anchor_pk_hex.clone(),
            1,
        )
        .await
        .unwrap(),
    );
    assert_eq!(engine.max_pending_writes(), 1);

    let (lock_ready_tx, lock_ready_rx) = mpsc::channel::<()>();
    let (release_lock_tx, release_lock_rx) = mpsc::channel::<()>();
    let wal_path_for_lock = wal_path.clone();
    let wal_locker = std::thread::spawn(move || {
        let conn = rusqlite::Connection::open(&wal_path_for_lock)
            .expect("abrir conexão SQLite auxiliar para bloquear WAL");
        conn.execute_batch("BEGIN IMMEDIATE;")
            .expect("adquirir lock exclusivo de escrita no SQLite WAL");
        let _ = lock_ready_tx.send(());
        // Timeout de segurança para evitar deadlock caso uma regressão bloqueie a worker thread.
        let _ = release_lock_rx.recv_timeout(Duration::from_secs(2));
        let _ = conn.execute_batch("ROLLBACK;");
    });
    lock_ready_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("thread auxiliar deve adquirir BEGIN IMMEDIATE");

    let env1 = sample_envelope(b"offload-wal-1", b"payload-1", vec![]);
    let env2 = sample_envelope(b"offload-wal-2", b"payload-2", vec![env1.record_hash]);

    let engine_w1 = Arc::clone(&engine);
    let env1_clone = env1.clone();
    let append1_task = tokio::spawn(async move {
        engine_w1
            .handle_command(
                creds,
                EvidentialIpcCommand::AppendEvidence {
                    envelope: env1_clone,
                },
            )
            .await
    });

    // Aguarda a escrita entrar no SQLite `BEGIN IMMEDIATE` dentro do actor dedicado de persistência.
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        !append1_task.is_finished(),
        "append1 deve permanecer bloqueado no actor dedicado enquanto a transação externa segura o WAL"
    );

    // Consulta `Status` no mesmo runtime Tokio single-thread deve completar imediatamente.
    let status_while_wal_blocked = tokio::time::timeout(
        Duration::from_millis(200),
        engine.handle_command(creds, EvidentialIpcCommand::Status),
    )
    .await
    .expect("Status não pode travar enquanto a persistência executa I/O bloqueante no SQLite");
    assert!(status_while_wal_blocked.ok);
    assert_eq!(status_while_wal_blocked.code, CODE_OK);
    assert_eq!(status_while_wal_blocked.wal_len, 0);

    // Segunda escrita concorrente excede `max_pending_writes = 1` e deve falhar fechado imediatamente.
    let backpressure_resp = tokio::time::timeout(
        Duration::from_millis(200),
        engine.handle_command(
            creds,
            EvidentialIpcCommand::AppendEvidence {
                envelope: env2.clone(),
            },
        ),
    )
    .await
    .expect("escrita acima de max_pending_writes deve falhar fechado imediatamente");
    assert!(!backpressure_resp.ok);
    assert_eq!(backpressure_resp.code, CODE_WRITE_BACKPRESSURE);

    // Libera o lock externo do SQLite e confirma conclusão limpa da escrita 1 e posterior escrita 2.
    let _ = release_lock_tx.send(());
    wal_locker.join().expect("encerrar thread auxiliar de lock");

    let resp1 = tokio::time::timeout(Duration::from_secs(2), append1_task)
        .await
        .expect("append1 deve concluir após liberação do lock SQLite")
        .expect("join append1");
    assert!(resp1.ok, "append1 falhou: {:?}", resp1.error);
    assert_eq!(resp1.code, CODE_OK);
    assert_eq!(resp1.wal_len, 1);
    assert_eq!(resp1.mmr_len, 1);

    let resp2 = engine
        .handle_command(
            creds,
            EvidentialIpcCommand::AppendEvidence { envelope: env2 },
        )
        .await;
    assert!(
        resp2.ok,
        "append2 após liberação do permit falhou: {:?}",
        resp2.error
    );
    assert_eq!(resp2.wal_len, 2);
    assert_eq!(resp2.mmr_len, 2);

    // Parte 2: bloqueia `FileLedgerEvidenceAnchor::anchor_commitment` no `open()` de um FIFO
    // e comprova que `Status` responde imediatamente sem travar a worker thread do Tokio.
    let wal_path_fifo = tmp.path().join("offload-anchor-wal.sqlite");
    let fifo_ledger = tmp.path().join("blocking-anchor.fifo");
    let anchor_signer_2 = MlDsa65DaemonSigner::from_seed_hex(&hex::encode(anchor_seed)).unwrap();
    let fifo_anchor = Arc::new(FileLedgerEvidenceAnchor::new(
        "offload-fifo-anchor",
        &fifo_ledger,
        anchor_signer_2,
    ));
    let fifo_engine = Arc::new(
        EvidentialDaemonEngine::open(
            &wal_path_fifo,
            policy,
            daemon_signer,
            fifo_anchor,
            anchor_pk_hex,
        )
        .await
        .unwrap(),
    );

    let c_fifo = CString::new(fifo_ledger.as_os_str().as_bytes()).unwrap();
    // SAFETY: `mkfifo` recebe caminho NUL-terminated válido em diretório temporário do teste.
    #[allow(unsafe_code)]
    let mkfifo_rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(
        mkfifo_rc, 0,
        "falha ao criar FIFO para teste de offload da âncora"
    );

    let (unblock_fifo_tx, unblock_fifo_rx) = mpsc::channel::<()>();
    let fifo_for_reader = fifo_ledger.clone();
    let fifo_watchdog = std::thread::spawn(move || {
        // Aguarda sinal explícito ou timeout de 400ms para destravar `open()` mesmo em regressão.
        let _ = unblock_fifo_rx.recv_timeout(Duration::from_millis(400));
        let _reader = std::fs::File::open(&fifo_for_reader);
    });

    let env_fifo = sample_envelope(b"offload-anchor-1", b"fifo-payload", vec![]);
    let fifo_engine_w = Arc::clone(&fifo_engine);
    let anchor_task = tokio::spawn(async move {
        fifo_engine_w
            .handle_command(
                creds,
                EvidentialIpcCommand::AppendEvidence { envelope: env_fifo },
            )
            .await
    });

    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(
        !anchor_task.is_finished(),
        "anchor_commitment deve estar bloqueado no FIFO dentro do actor dedicado"
    );

    let status_while_anchor_blocked = tokio::time::timeout(
        Duration::from_millis(150),
        fifo_engine.handle_command(creds, EvidentialIpcCommand::Status),
    )
    .await
    .expect("Status não pode travar enquanto anchor_commitment executa I/O bloqueante");
    assert!(status_while_anchor_blocked.ok);
    assert_eq!(status_while_anchor_blocked.code, CODE_OK);
    assert_eq!(status_while_anchor_blocked.wal_len, 0);

    let _ = unblock_fifo_tx.send(());
    fifo_watchdog.join().expect("encerrar watchdog do FIFO");

    let fifo_resp = tokio::time::timeout(Duration::from_secs(2), anchor_task)
        .await
        .expect("anchor_task deve concluir após desbloqueio do FIFO")
        .expect("join anchor_task");
    assert!(!fifo_resp.ok);
    assert_eq!(fifo_resp.code, CODE_ANCHOR_FAILED_WAL_ROLLED_BACK);
    assert_eq!(fifo_resp.wal_len, 0);

    // Parte 3 (DB-T18): payload IPC excedendo `MAX_EVIDENTIAL_IPC_LINE_BYTES` deve ser rejeitado
    // em modo fail-closed sem corromper o WAL nem impedir atendimento a clientes legítimos.
    use arkhe_evidential_daemon::server::{serve_unix_socket, MAX_EVIDENTIAL_IPC_LINE_BYTES};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;
    use tokio::sync::watch;

    let oversized_socket_path = tmp.path().join("offload-oversized.sock");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_handle = serve_unix_socket(
        &oversized_socket_path,
        Arc::clone(&engine),
        shutdown_rx,
        Duration::from_secs(5),
        Duration::from_secs(2),
    )
    .await
    .expect("iniciar socket Unix do daemon para validação de payload oversized");

    let mut attacker = UnixStream::connect(&oversized_socket_path)
        .await
        .expect("conectar cliente oversized ao socket Unix do daemon");
    let chunk = vec![b'A'; 16 * 1024];
    let target_bytes = MAX_EVIDENTIAL_IPC_LINE_BYTES + 64 * 1024;
    let mut sent = 0usize;
    let mut write_failed_early = false;
    while sent < target_bytes {
        match tokio::time::timeout(Duration::from_secs(1), attacker.write_all(&chunk)).await {
            Ok(Ok(())) => sent += chunk.len(),
            Ok(Err(_)) => {
                write_failed_early = true;
                break;
            }
            Err(_) => break,
        }
    }
    if !write_failed_early {
        let mut probe = [0u8; 64];
        let close_res = tokio::time::timeout(Duration::from_secs(1), attacker.read(&mut probe))
            .await
            .expect(
                "daemon deve encerrar conexão com payload oversized fail-closed antes do read_timeout",
            );
        match close_res {
            Ok(0) | Err(_) => {}
            Ok(n) => panic!(
                "daemon não pode aceitar payload excedendo MAX_EVIDENTIAL_IPC_LINE_BYTES; recebeu {n} bytes inesperados"
            ),
        }
    }
    drop(attacker);

    // Após a rejeição do payload oversized, cliente legítimo deve continuar recebendo Status OK
    // com exatamente o mesmo estado comprometido (wal_len == 2, mmr_len == 2) e sem bypass.
    let legit_client = EvidentialDaemonClient::new(&oversized_socket_path, &daemon_pk_hex)
        .expect("criar cliente legítimo após rejeição de payload oversized");
    let status_after_oversized =
        tokio::time::timeout(Duration::from_secs(2), legit_client.status())
            .await
            .expect("cliente legítimo não pode expirar após rejeição de payload oversized")
            .expect("cliente legítimo deve receber resposta de status válida");
    assert!(
        status_after_oversized.ok,
        "status após rejeição de payload oversized deve retornar ok"
    );
    assert_eq!(status_after_oversized.code, CODE_OK);
    assert_eq!(status_after_oversized.wal_len, 2);
    assert_eq!(status_after_oversized.mmr_len, 2);

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_handle).await;
}

fn inject_unknown_field(mut value: serde_json::Value) -> serde_json::Value {
    value
        .as_object_mut()
        .expect("payload JSON deve ser um objeto")
        .insert(
            "unexpected_unknown_field".to_string(),
            serde_json::json!(true),
        );
    value
}

#[test]
fn f01_evidential_ipc_and_receipt_reject_unknown_fields() {
    use arkhe_evidential_daemon::protocol::{
        AnchorReconciliationReport, EvidentialIpcResponse, EvidentialReceipt, WalEntry, WalTip,
    };

    let env = sample_envelope(b"f01-schema-subject", b"f01-schema-payload", vec![]);
    let digest = env.record_hash;
    let mmr_root = Digest32::blake3(b"arkhe:f01:mmr-root:v1\0", b"root-1");
    let proof_digest = Digest32::blake3(b"arkhe:f01:proof-digest:v1\0", b"proof-1");

    let creds = EvidentialPeerCredentials {
        uid: 1000,
        gid: 1000,
        pid: Some(4242),
    };
    let cmd_status = EvidentialIpcCommand::Status;
    let cmd_get = EvidentialIpcCommand::GetEvidence {
        record_hash_hex: digest.to_hex(),
    };
    let cmd_append = EvidentialIpcCommand::AppendEvidence {
        envelope: env.clone(),
    };
    let commitment = AnchorCommitment {
        record_hash: digest,
        prospective_mmr_root: mmr_root,
        prospective_leaf_count: 1,
        wal_sequence: 1,
    };
    let anchor_proof = AnchorProof {
        anchor_id: "f01-anchor-v1".into(),
        record_hash_hex: digest.to_hex(),
        mmr_root_hex: mmr_root.to_hex(),
        leaf_count: 1,
        proof_digest_hex: proof_digest.to_hex(),
        authority_public_key_hex: "aa".repeat(32),
        fips204_context_hex: hex::encode(arkhe_evidential_daemon::protocol::FIPS204_ANCHOR_CONTEXT),
        authority_signature_hex: "bb".repeat(32),
    };
    let receipt = EvidentialReceipt {
        record_hash_hex: digest.to_hex(),
        mmr_root_hex: mmr_root.to_hex(),
        mmr_leaf_count: 1,
        wal_sequence: 1,
        anchor_id: "f01-anchor-v1".into(),
        anchor_proof_digest_hex: proof_digest.to_hex(),
        signer_public_key_hex: "cc".repeat(32),
        fips204_context_hex: hex::encode(
            arkhe_evidential_daemon::protocol::FIPS204_RECEIPT_CONTEXT,
        ),
        signature_hex: "dd".repeat(32),
    };
    let response = EvidentialIpcResponse {
        ok: true,
        code: CODE_OK.into(),
        peer_uid: Some(1000),
        peer_pid: Some(4242),
        mmr_root_hex: mmr_root.to_hex(),
        mmr_len: 1,
        wal_len: 1,
        envelope: Some(env.clone()),
        receipt: Some(receipt.clone()),
        error: None,
    };
    let wal_entry = WalEntry {
        wal_sequence: 1,
        envelope: env,
        anchor_proof: anchor_proof.clone(),
        receipt: receipt.clone(),
    };
    let wal_tip = WalTip {
        wal_sequence: 1,
        record_hash: Some(digest),
        mmr_root: Some(mmr_root),
    };
    let report = AnchorReconciliationReport {
        retained_anchors: 1,
        reconciled_orphans: 0,
    };

    macro_rules! assert_schema_closed {
        ($ty:ty, $val:expr, $label:expr) => {{
            let valid_json = serde_json::to_value(&$val).expect("serializar payload válido");
            let roundtrip: $ty = serde_json::from_value(valid_json.clone())
                .expect(concat!("desserialização válida deve passar para ", $label));
            assert_eq!(roundtrip, $val);

            let polluted_json = inject_unknown_field(valid_json);
            let err = serde_json::from_value::<$ty>(polluted_json).expect_err(concat!(
                "F0.1: ",
                $label,
                " deve rejeitar campo desconhecido (deny_unknown_fields)"
            ));
            assert!(
                err.to_string().contains("unknown field"),
                "erro de {} deve indicar campo desconhecido, obtido: {err}",
                $label
            );
        }};
    }

    assert_schema_closed!(
        EvidentialPeerCredentials,
        creds,
        "EvidentialPeerCredentials"
    );
    let status_json = serde_json::to_value(&cmd_status).expect("serializar Status");
    assert_eq!(
        serde_json::from_value::<EvidentialIpcCommand>(status_json).expect("desserializar Status"),
        cmd_status
    );
    assert_schema_closed!(
        EvidentialIpcCommand,
        cmd_get,
        "EvidentialIpcCommand::GetEvidence"
    );
    assert_schema_closed!(
        EvidentialIpcCommand,
        cmd_append,
        "EvidentialIpcCommand::AppendEvidence"
    );
    assert_schema_closed!(AnchorCommitment, commitment, "AnchorCommitment");
    assert_schema_closed!(AnchorProof, anchor_proof, "AnchorProof");
    assert_schema_closed!(EvidentialReceipt, receipt, "EvidentialReceipt");
    assert_schema_closed!(EvidentialIpcResponse, response, "EvidentialIpcResponse");
    assert_schema_closed!(WalEntry, wal_entry, "WalEntry");
    assert_schema_closed!(WalTip, wal_tip, "WalTip");
    assert_schema_closed!(
        AnchorReconciliationReport,
        report,
        "AnchorReconciliationReport"
    );
}

#[tokio::test]
async fn reconcile_rejects_oversized_anchor_ledger_fail_closed() {
    use arkhe_evidential_daemon::anchor::{
        MAX_ANCHOR_LEDGER_LINE_BYTES, MAX_ANCHOR_LEDGER_TOTAL_BYTES,
    };
    use arkhe_evidential_daemon::protocol::WalTip;

    let tmp = TempDir::new().unwrap();
    let anchor_seed = [0x95u8; 32];
    let anchor_pk_hex = ml_dsa_65_pk_hex_for_seed(anchor_seed);

    let tip = WalTip {
        wal_sequence: 1,
        record_hash: None,
        mmr_root: None,
    };

    // 1. Linha individual acima de MAX_ANCHOR_LEDGER_LINE_BYTES deve falhar fechado
    //    mesmo sendo a última/única linha do ledger (não pode ser descartada como truncamento).
    let oversized_line_ledger = tmp.path().join("oversized-line-anchor.ndjson");
    {
        let mut f = std::fs::File::create(&oversized_line_ledger).unwrap();
        let padding = "x".repeat(MAX_ANCHOR_LEDGER_LINE_BYTES + 128);
        writeln!(f, "{{\"anchor_id\":\"{padding}\"}}").unwrap();
        f.sync_all().unwrap();
    }
    let signer_1 = MlDsa65DaemonSigner::from_seed_hex_with_pinned_pk(
        &hex::encode(anchor_seed),
        &anchor_pk_hex,
    )
    .unwrap();
    let anchor_1 =
        FileLedgerEvidenceAnchor::new("oversized-line-anchor", &oversized_line_ledger, signer_1);
    let line_err = anchor_1
        .reconcile_with_wal_tip(&tip)
        .await
        .expect_err("reconciliação deve rejeitar linha acima de MAX_ANCHOR_LEDGER_LINE_BYTES");
    assert!(
        matches!(line_err, EvidentialError::AnchorReconciliationFailed(_)),
        "erro esperado AnchorReconciliationFailed para linha acima do teto, obtido: {line_err:?}"
    );

    // 2. Múltiplas linhas válidas cujo total excede MAX_ANCHOR_LEDGER_TOTAL_BYTES devem falhar fechado.
    let oversized_total_ledger = tmp.path().join("oversized-total-anchor.ndjson");
    let signer_2 = MlDsa65DaemonSigner::from_seed_hex_with_pinned_pk(
        &hex::encode(anchor_seed),
        &anchor_pk_hex,
    )
    .unwrap();
    let anchor_2 =
        FileLedgerEvidenceAnchor::new("oversized-total-anchor", &oversized_total_ledger, signer_2);
    let sample_env = sample_envelope(b"oversized-total", b"payload", vec![]);
    let sample_commitment = AnchorCommitment {
        record_hash: sample_env.record_hash,
        prospective_mmr_root: Digest32::blake3(b"arkhe:test:oversized-root\0", b"leaf-1"),
        prospective_leaf_count: 1,
        wal_sequence: 1,
    };
    let valid_proof = anchor_2
        .anchor_commitment(&sample_commitment)
        .await
        .expect("ancorar prova válida de referência");
    let valid_line = format!("{}\n", serde_json::to_string(&valid_proof).unwrap());
    assert!(
        valid_line.len() <= MAX_ANCHOR_LEDGER_LINE_BYTES,
        "linha de prova válida deve caber dentro de MAX_ANCHOR_LEDGER_LINE_BYTES"
    );
    {
        let mut f = std::fs::File::create(&oversized_total_ledger).unwrap();
        let mut written = 0usize;
        while written <= MAX_ANCHOR_LEDGER_TOTAL_BYTES {
            f.write_all(valid_line.as_bytes()).unwrap();
            written = written.saturating_add(valid_line.len());
        }
        f.sync_all().unwrap();
    }
    let total_err = anchor_2
        .reconcile_with_wal_tip(&tip)
        .await
        .expect_err("reconciliação deve rejeitar ledger acima de MAX_ANCHOR_LEDGER_TOTAL_BYTES");
    assert!(
        matches!(total_err, EvidentialError::AnchorReconciliationFailed(_)),
        "erro esperado AnchorReconciliationFailed para total acima do teto, obtido: {total_err:?}"
    );

    // 3. Sanidade: ledger válido dentro dos limites continua reconciliando com sucesso.
    let valid_ledger = tmp.path().join("valid-bounded-anchor.ndjson");
    std::fs::write(&valid_ledger, valid_line.as_bytes()).unwrap();
    let signer_3 = MlDsa65DaemonSigner::from_seed_hex_with_pinned_pk(
        &hex::encode(anchor_seed),
        &anchor_pk_hex,
    )
    .unwrap();
    let anchor_3 = FileLedgerEvidenceAnchor::new("valid-bounded-anchor", &valid_ledger, signer_3);
    let report = anchor_3
        .reconcile_with_wal_tip(&tip)
        .await
        .expect("ledger válido dentro dos limites deve reconciliar sem erro");
    assert_eq!(report.retained_anchors, 1);
    assert_eq!(report.reconciled_orphans, 0);
}
