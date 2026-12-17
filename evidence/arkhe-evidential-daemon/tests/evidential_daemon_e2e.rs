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
use arkhe_mmr::Mmr;
use arkhe_wormgraph::WormGraph;
use async_trait::async_trait;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use std::fs::OpenOptions;
use std::io::Write;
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

#[tokio::test]
async fn out_of_process_daemon_recovers_from_torn_trailing_wal_line() {
    let tmp = TempDir::new().unwrap();
    let uid = current_uid();

    let daemon_seed = [0x81u8; 32];
    let daemon_pk_hex = ml_dsa_65_pk_hex_for_seed(daemon_seed);
    let anchor_seed = [0x82u8; 32];
    let anchor_pk_hex = ml_dsa_65_pk_hex_for_seed(anchor_seed);

    let wal_path = tmp.path().join("torn-tail-wal.ndjson");
    let anchor_ledger = tmp.path().join("torn-tail-anchor.ndjson");

    // 1. Grava uma entrada válida e encerra o daemon.
    let sock1 = tmp.path().join("torn-1.sock");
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

    let env1 = sample_envelope(b"torn-tail-rec-1", b"payload-1", vec![]);
    let client1 = EvidentialDaemonClient::new(&sock1, &daemon_pk_hex).unwrap();
    let committed1 = client1.append_evidence(env1.clone()).await.unwrap();
    assert!(committed1.ok);
    assert_eq!(committed1.wal_len, 1);
    drop(daemon1);

    let valid_wal_len = std::fs::metadata(&wal_path).unwrap().len();

    // 2. Injeta fragmento JSON incompleto sem '\n' ao final do WAL (simulando SIGKILL / queda de energia).
    let mut wal_file = OpenOptions::new().append(true).open(&wal_path).unwrap();
    wal_file
        .write_all(br#"{"wal_sequence":2,"envelope":{"kind":"torn-crash-fragment"#)
        .unwrap();
    wal_file.sync_all().unwrap();
    drop(wal_file);
    assert!(std::fs::metadata(&wal_path).unwrap().len() > valid_wal_len);

    // 3. Reinicia o daemon: deve truncar o fragmento final, iniciar com sucesso e preservar wal_len == 1.
    let sock2 = tmp.path().join("torn-2.sock");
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

    assert_eq!(
        std::fs::metadata(&wal_path).unwrap().len(),
        valid_wal_len,
        "WAL deve ser truncado de volta ao último limite válido de '\\n'"
    );

    let client2 = EvidentialDaemonClient::new(&sock2, &daemon_pk_hex).unwrap();
    let status = client2.status().await.unwrap();
    assert!(status.ok);
    assert_eq!(status.wal_len, 1);
    assert_eq!(status.mmr_len, 1);

    let loaded1 = client2
        .get_evidence(&env1.record_hash.to_hex())
        .await
        .unwrap();
    assert!(loaded1.ok);
    assert_eq!(loaded1.envelope, Some(env1.clone()));

    // 4. Confirma que uma segunda entrada é gravada normalmente com wal_sequence == 2.
    let env2 = sample_envelope(b"torn-tail-rec-2", b"payload-2", vec![env1.record_hash]);
    let committed2 = client2.append_evidence(env2.clone()).await.unwrap();
    assert!(committed2.ok);
    assert_eq!(committed2.code, CODE_OK);
    assert_eq!(committed2.wal_len, 2);
    assert_eq!(committed2.mmr_len, 2);
    let receipt2 = committed2.receipt.expect("receipt da segunda entrada");
    assert_eq!(receipt2.wal_sequence, 2);
}

#[tokio::test]
async fn out_of_process_daemon_rejects_mid_file_wal_corruption_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let uid = current_uid();

    let daemon_seed = [0x83u8; 32];
    let daemon_pk_hex = ml_dsa_65_pk_hex_for_seed(daemon_seed);
    let anchor_seed = [0x84u8; 32];
    let anchor_pk_hex = ml_dsa_65_pk_hex_for_seed(anchor_seed);

    let wal_path = tmp.path().join("mid-corrupt-wal.ndjson");
    let anchor_ledger = tmp.path().join("mid-corrupt-anchor.ndjson");

    // 1. Grava duas entradas válidas no WAL.
    let sock1 = tmp.path().join("mid-1.sock");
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
    let env1 = sample_envelope(b"mid-corrupt-rec-1", b"payload-1", vec![]);
    let r1 = client1.append_evidence(env1.clone()).await.unwrap();
    assert!(r1.ok);
    let env2 = sample_envelope(b"mid-corrupt-rec-2", b"payload-2", vec![env1.record_hash]);
    let r2 = client1.append_evidence(env2).await.unwrap();
    assert!(r2.ok);
    drop(daemon1);

    // 2. Corrompe a linha 1 mantendo a linha 2 válida intacta ao final do arquivo.
    let original = std::fs::read_to_string(&wal_path).unwrap();
    let lines: Vec<&str> = original.lines().collect();
    assert_eq!(lines.len(), 2);
    let corrupted = format!("{{\"corrupted_mid_line\":true\n{}\n", lines[1]);
    std::fs::write(&wal_path, &corrupted).unwrap();

    // 3. Executa o binário do daemon e verifica encerramento fail-closed com status não zero.
    let bin = env!("CARGO_BIN_EXE_arkhe-evidential-daemon");
    let sock2 = tmp.path().join("mid-2.sock");
    let output = Command::new(bin)
        .arg("--socket")
        .arg(&sock2)
        .arg("--wal-path")
        .arg(&wal_path)
        .arg("--anchor-ledger-path")
        .arg(&anchor_ledger)
        .arg("--signing-key-seed-hex")
        .arg(hex::encode(daemon_seed))
        .arg("--pinned-public-key-hex")
        .arg(&daemon_pk_hex)
        .arg("--anchor-signing-key-seed-hex")
        .arg(hex::encode(anchor_seed))
        .arg("--pinned-anchor-public-key-hex")
        .arg(&anchor_pk_hex)
        .arg("--allowed-uids")
        .arg(uid.to_string())
        .output()
        .expect("executar daemon com WAL corrompido no meio");

    assert!(
        !output.status.success(),
        "daemon deve falhar fechado (exit != 0) diante de corrupção no meio do WAL"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("entrada WAL corrompida na linha 1"),
        "stderr deve reportar corrupção fail-closed na linha 1; obtido: {stderr}"
    );
}

#[tokio::test]
async fn out_of_process_daemon_reconciles_orphaned_anchor_on_restart() {
    let tmp = TempDir::new().unwrap();
    let uid = current_uid();

    let daemon_seed = [0x85u8; 32];
    let daemon_pk_hex = ml_dsa_65_pk_hex_for_seed(daemon_seed);
    let anchor_seed = [0x86u8; 32];
    let anchor_pk_hex = ml_dsa_65_pk_hex_for_seed(anchor_seed);

    let wal_path = tmp.path().join("orphan-anchor-wal.ndjson");
    let anchor_ledger = tmp.path().join("orphan-anchor-ledger.ndjson");

    // 1. Grava uma entrada válida (wal_sequence == 1, leaf_count == 1).
    let sock1 = tmp.path().join("orphan-1.sock");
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

    let env1 = sample_envelope(b"orphan-anchor-rec-1", b"payload-1", vec![]);
    let client1 = EvidentialDaemonClient::new(&sock1, &daemon_pk_hex).unwrap();
    let committed1 = client1.append_evidence(env1.clone()).await.unwrap();
    assert!(committed1.ok);
    assert_eq!(committed1.wal_len, 1);
    drop(daemon1);

    // 2. Simula queda abrupta entre a persistência da âncora e o commit no WAL:
    //    grava uma prova assinada não comprometida para env2 (leaf_count == 2) no ledger da âncora.
    let env2 = sample_envelope(b"orphan-anchor-rec-2", b"payload-2", vec![env1.record_hash]);
    let mut mmr = Mmr::new();
    mmr.append(env1.record_hash.0);
    mmr.append(env2.record_hash.0);
    let orphan_commitment = AnchorCommitment {
        record_hash: env2.record_hash,
        prospective_mmr_root: Digest32(mmr.root()),
        prospective_leaf_count: 2,
        wal_sequence: 2,
    };
    let anchor_signer = MlDsa65DaemonSigner::from_seed_hex_with_pinned_pk(
        &hex::encode(anchor_seed),
        &anchor_pk_hex,
    )
    .unwrap();
    let manual_anchor =
        FileLedgerEvidenceAnchor::new("arkhe-evidential-anchor-v1", &anchor_ledger, anchor_signer);
    manual_anchor
        .anchor_commitment(&orphan_commitment)
        .await
        .unwrap();

    let lines_before_restart: Vec<String> = std::fs::read_to_string(&anchor_ledger)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(String::from)
        .collect();
    assert_eq!(
        lines_before_restart.len(),
        2,
        "ledger da âncora deve conter a prova comprometida e a prova órfã antes do restart"
    );

    // 3. Reinicia o daemon: deve reconciliar a prova órfã contra o topo do WAL (leaf_count == 1).
    let sock2 = tmp.path().join("orphan-2.sock");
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

    let lines_after_reconcile: Vec<String> = std::fs::read_to_string(&anchor_ledger)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(String::from)
        .collect();
    assert_eq!(
        lines_after_reconcile.len(),
        1,
        "prova órfã de ancoragem à frente do topo do WAL deve ser reconciliada na inicialização"
    );

    let client2 = EvidentialDaemonClient::new(&sock2, &daemon_pk_hex).unwrap();
    let status = client2.status().await.unwrap();
    assert!(status.ok);
    assert_eq!(status.wal_len, 1);
    assert_eq!(status.mmr_len, 1);

    // 4. Retenta o append de env2 e confirma commit limpo com wal_sequence contíguo == 2.
    let committed2 = client2.append_evidence(env2.clone()).await.unwrap();
    assert!(committed2.ok);
    assert_eq!(committed2.code, CODE_OK);
    assert_eq!(committed2.wal_len, 2);
    assert_eq!(committed2.mmr_len, 2);
    let receipt2 = committed2.receipt.expect("receipt da entrada retentada");
    assert_eq!(receipt2.wal_sequence, 2);

    let lines_after_commit: Vec<String> = std::fs::read_to_string(&anchor_ledger)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(String::from)
        .collect();
    assert_eq!(lines_after_commit.len(), 2);
    let second_proof: AnchorProof = serde_json::from_str(&lines_after_commit[1]).unwrap();
    assert_eq!(second_proof.record_hash_hex, env2.record_hash.to_hex());
    assert_eq!(second_proof.leaf_count, 2);
}
