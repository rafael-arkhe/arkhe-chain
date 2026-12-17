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
    EvidentialDaemonClient, EvidentialDaemonEngine, MlDsa65DaemonSigner,
};
use arkhe_wormgraph::WormGraph;
use async_trait::async_trait;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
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
    let (pk, _sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
    hex::encode(pk.into_bytes())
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
    signer: MlDsa65DaemonSigner,
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl EvidenceAnchor for DelayedSignedAnchor {
    async fn anchor_commitment(
        &self,
        commitment: &AnchorCommitment,
    ) -> Result<AnchorProof, EvidentialError> {
        use arkhe_evidential_daemon::protocol::DaemonReceiptSigner;

        self.started.notify_one();
        self.release.notified().await;
        let proof_digest_hex = blake3::hash(commitment.record_hash.as_bytes())
            .to_hex()
            .to_string();
        let mut proof = AnchorProof {
            anchor_id: "delayed-drain-anchor".into(),
            record_hash_hex: commitment.record_hash.to_hex(),
            mmr_root_hex: commitment.prospective_mmr_root.to_hex(),
            leaf_count: commitment.prospective_leaf_count,
            proof_digest_hex,
            authority_public_key_hex: self.signer.public_key_hex(),
            fips204_context_hex: hex::encode(
                arkhe_evidential_daemon::protocol::FIPS204_ANCHOR_CONTEXT,
            ),
            authority_signature_hex: String::new(),
        };
        let payload = proof.signing_payload();
        proof.authority_signature_hex = self.signer.sign_raw_with_context(
            &payload,
            arkhe_evidential_daemon::protocol::FIPS204_ANCHOR_CONTEXT,
        )?;
        Ok(proof)
    }
}

#[tokio::test]
async fn evidential_daemon_drains_inflight_append_and_times_out_idle_peer() {
    use tokio::io::AsyncReadExt;
    use tokio::net::UnixStream;

    let tmp = TempDir::new().unwrap();
    let wal_path = tmp.path().join("drain-wal.ndjson");
    let sock = tmp.path().join("drain.sock");
    let uid = current_uid();
    let pid = std::process::id() as i32;

    let daemon_seed = [0x81u8; 32];
    let anchor_seed = [0x82u8; 32];
    let daemon_pk_hex = ml_dsa_65_pk_hex_for_seed(daemon_seed);
    let anchor_pk_hex = ml_dsa_65_pk_hex_for_seed(anchor_seed);

    let daemon_signer =
        Arc::new(MlDsa65DaemonSigner::from_seed_hex(&hex::encode(daemon_seed)).unwrap());
    let anchor_signer =
        MlDsa65DaemonSigner::from_seed_hex(&hex::encode(anchor_seed)).unwrap();
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let anchor = Arc::new(DelayedSignedAnchor {
        signer: anchor_signer,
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
}
