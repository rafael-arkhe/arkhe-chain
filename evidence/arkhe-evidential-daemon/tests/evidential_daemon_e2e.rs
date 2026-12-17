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

struct DelayedEvidenceAnchor {
    inner: Arc<arkhe_evidential_daemon::FileLedgerEvidenceAnchor>,
    delay: Duration,
    entered: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl EvidenceAnchor for DelayedEvidenceAnchor {
    async fn anchor_commitment(
        &self,
        commitment: &AnchorCommitment,
    ) -> Result<AnchorProof, EvidentialError> {
        self.entered.notify_one();
        tokio::time::sleep(self.delay).await;
        self.inner.anchor_commitment(commitment).await
    }
}

#[tokio::test]
async fn evidential_daemon_drains_inflight_append_and_times_out_idle_peer() {
    use tokio::io::AsyncReadExt;
    use tokio::net::UnixStream;

    let tmp = TempDir::new().unwrap();
    let uid = current_uid();
    let pid = std::process::id() as i32;

    let daemon_seed = [0x81u8; 32];
    let daemon_pk_hex = ml_dsa_65_pk_hex_for_seed(daemon_seed);
    let anchor_seed = [0x82u8; 32];
    let anchor_pk_hex = ml_dsa_65_pk_hex_for_seed(anchor_seed);

    let daemon_signer = Arc::new(
        MlDsa65DaemonSigner::from_seed_hex_with_pinned_pk(
            &hex::encode(daemon_seed),
            &daemon_pk_hex,
        )
        .unwrap(),
    );
    let anchor_signer = MlDsa65DaemonSigner::from_seed_hex_with_pinned_pk(
        &hex::encode(anchor_seed),
        &anchor_pk_hex,
    )
    .unwrap();
    let base_anchor = Arc::new(arkhe_evidential_daemon::FileLedgerEvidenceAnchor::new(
        "delayed-anchor-v1",
        tmp.path().join("delayed-anchor.ndjson"),
        anchor_signer,
    ));
    let entered = Arc::new(tokio::sync::Notify::new());
    let delayed_anchor = Arc::new(DelayedEvidenceAnchor {
        inner: base_anchor,
        delay: Duration::from_millis(180),
        entered: Arc::clone(&entered),
    });

    let policy = EvidentialPeerPolicy::new(vec![uid], Some(vec![pid])).unwrap();
    let engine = Arc::new(
        EvidentialDaemonEngine::open(
            &tmp.path().join("drain-wal.ndjson"),
            policy,
            daemon_signer,
            delayed_anchor,
            anchor_pk_hex,
        )
        .await
        .unwrap(),
    );

    let sock = tmp.path().join("drain-evidential.sock");
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let read_timeout = Duration::from_millis(150);
    let drain_timeout = Duration::from_secs(2);
    let server_handle = arkhe_evidential_daemon::serve_unix_socket(
        &sock,
        engine,
        shutdown_rx,
        read_timeout,
        drain_timeout,
    )
    .await
    .unwrap();

    // 1. Peer ocioso que conecta sem enviar linha deve ser fechado após read_timeout.
    let mut idle_peer = UnixStream::connect(&sock).await.unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_millis(800), idle_peer.read(&mut buf))
        .await
        .expect("peer ocioso deve ser desconectado após read_timeout")
        .expect("leitura do peer ocioso deve terminar com EOF");
    assert_eq!(
        n, 0,
        "servidor evidencial deve encerrar peer ocioso com EOF"
    );

    // 2. AppendEvidence em andamento deve drenar e devolver recibo assinado antes do unlink do socket.
    let client = EvidentialDaemonClient::new(&sock, &daemon_pk_hex).unwrap();
    let env = sample_envelope(b"drain-rec-1", b"inflight-payload", vec![]);
    let append_task = tokio::spawn(async move { client.append_evidence(env).await });

    // Aguarda a âncora iniciar para garantir que o pedido está realmente em andamento.
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .expect("append deve entrar na fase de ancoragem");

    // Sinaliza shutdown enquanto AppendEvidence ainda está executando.
    let _ = shutdown_tx.send(true);

    // O servidor deve aguardar o append em andamento concluir antes de encerrar e remover o socket.
    let resp = tokio::time::timeout(Duration::from_secs(2), append_task)
        .await
        .expect("append em andamento deve concluir durante drenagem")
        .unwrap()
        .expect("append em andamento deve retornar recibo ML-DSA-65 válido");
    assert!(resp.ok);
    assert_eq!(resp.code, CODE_OK);
    assert_eq!(resp.wal_len, 1);

    tokio::time::timeout(Duration::from_secs(2), server_handle)
        .await
        .expect("serve_unix_socket deve encerrar após drenar conexões")
        .unwrap();
    assert!(
        !sock.exists(),
        "socket evidencial deve ser removido após drenagem"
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
    use arkhe_evidential_daemon::FileEvidentialWal;
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp = TempDir::new().unwrap();
    let wal_path = tmp.path().join("o1-wal-parity.ndjson");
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

    // Verifica diretamente que FileEvidentialWal não incrementa entry_count quando append_atomic falha.
    let direct_wal = FileEvidentialWal::open(&wal_path).unwrap();
    let initial_scans = direct_wal.full_scan_count();
    assert_eq!(direct_wal.len().unwrap(), (total_appends + 1) as u64);
    assert_eq!(direct_wal.full_scan_count(), initial_scans);

    let last_persisted: WalEntry = direct_wal.load_entries().unwrap().pop().unwrap();
    let scans_after_load = direct_wal.full_scan_count();
    let orig_perms = std::fs::metadata(&wal_path).unwrap().permissions();
    let mut readonly_perms = orig_perms.clone();
    readonly_perms.set_mode(0o444);
    std::fs::set_permissions(&wal_path, readonly_perms).unwrap();

    let append_err = direct_wal.append_atomic(&last_persisted);
    std::fs::set_permissions(&wal_path, orig_perms).unwrap();
    assert!(
        append_err.is_err(),
        "append_atomic em WAL somente leitura deve falhar"
    );
    assert_eq!(
        direct_wal.len().unwrap(),
        (total_appends + 1) as u64,
        "falha em append_atomic não pode incrementar entry_count"
    );
    assert_eq!(direct_wal.full_scan_count(), scans_after_load);
}
