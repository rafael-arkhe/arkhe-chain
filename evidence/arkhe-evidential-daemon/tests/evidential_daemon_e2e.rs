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

struct SwitchableAnchor {
    inner: arkhe_evidential_daemon::FileLedgerEvidenceAnchor,
    fail_next: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl EvidenceAnchor for SwitchableAnchor {
    async fn anchor_commitment(
        &self,
        commitment: &AnchorCommitment,
    ) -> Result<AnchorProof, EvidentialError> {
        if self.fail_next.load(std::sync::atomic::Ordering::Acquire) {
            return Err(EvidentialError::AnchorFailed(
                "falha simulada de ancoragem".into(),
            ));
        }
        self.inner.anchor_commitment(commitment).await
    }
}

#[tokio::test]
async fn evidential_daemon_sidecar_wal_and_cached_peaks_parity() {
    use arkhe_evidential_daemon::wal::{sidecar_meta_path, WalSidecarMeta};
    use arkhe_evidential_daemon::FileLedgerEvidenceAnchor;
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp = TempDir::new().unwrap();
    let wal_path = tmp.path().join("sidecar-wal.ndjson");
    let meta_path = sidecar_meta_path(&wal_path);
    let anchor_ledger = tmp.path().join("sidecar-anchor.ndjson");

    let uid = current_uid();
    let pid = std::process::id() as i32;
    let creds = EvidentialPeerCredentials {
        uid,
        gid: uid,
        pid: Some(pid),
    };

    let daemon_seed = [0x81u8; 32];
    let anchor_seed = [0x82u8; 32];
    let anchor_pk_hex = ml_dsa_65_pk_hex_for_seed(anchor_seed);

    let signer = Arc::new(MlDsa65DaemonSigner::from_seed_hex(&hex::encode(daemon_seed)).unwrap());
    let anchor_signer = MlDsa65DaemonSigner::from_seed_hex(&hex::encode(anchor_seed)).unwrap();
    let switchable_anchor = Arc::new(SwitchableAnchor {
        inner: FileLedgerEvidenceAnchor::new("sidecar-test-anchor", &anchor_ledger, anchor_signer),
        fail_next: AtomicBool::new(false),
    });
    let policy = EvidentialPeerPolicy::new(vec![uid], Some(vec![pid])).unwrap();

    let engine = EvidentialDaemonEngine::open(
        &wal_path,
        policy.clone(),
        Arc::clone(&signer) as Arc<dyn arkhe_evidential_daemon::protocol::DaemonReceiptSigner>,
        Arc::clone(&switchable_anchor) as Arc<dyn EvidenceAnchor>,
        anchor_pk_hex.clone(),
    )
    .await
    .unwrap();

    assert_eq!(
        engine.wal_full_scan_count(),
        1,
        "startup deve executar exatamente uma varredura completa do WAL"
    );

    // Sondas iniciais (Status, Health, GetEvidence) não devem disparar varredura do WAL.
    let status = engine
        .handle_command(creds, EvidentialIpcCommand::Status)
        .await;
    assert!(status.ok);
    assert_eq!(status.wal_len, 0);
    let health = engine
        .handle_command(creds, EvidentialIpcCommand::Health)
        .await;
    assert!(health.ok);
    assert_eq!(health.wal_len, 0);
    let missing = engine
        .handle_command(
            creds,
            EvidentialIpcCommand::GetEvidence {
                record_hash_hex: Digest32([0xAAu8; 32]).to_hex(),
            },
        )
        .await;
    assert!(missing.ok);
    assert!(missing.envelope.is_none());
    assert_eq!(
        engine.wal_full_scan_count(),
        1,
        "Status, Health e GetEvidence devem usar contador O(1) sem reler o WAL"
    );

    // 512 AppendEvidence consecutivos com verificação bit a bit contra rebuild().
    let mut record_hashes = Vec::with_capacity(514);
    let mut prev_hash: Option<Digest32> = None;
    for i in 0..512u64 {
        let parents = prev_hash.into_iter().collect();
        let env = sample_envelope(
            format!("sidecar-rec-{i}").as_bytes(),
            format!("sidecar-payload-{i}").as_bytes(),
            parents,
        );
        let hash = env.record_hash;
        let resp = engine
            .handle_command(
                creds,
                EvidentialIpcCommand::AppendEvidence { envelope: env },
            )
            .await;
        assert!(resp.ok, "append #{i} falhou: {:?}", resp.error);
        assert_eq!(resp.code, CODE_OK);
        assert_eq!(resp.wal_len, i + 1);
        assert_eq!(resp.mmr_len, (i + 1) as usize);
        record_hashes.push(hash);
        prev_hash = Some(hash);

        if i < 16 || i == 255 || i == 511 {
            let rebuilt = arkhe_wormgraph::regenerate::rebuild(&record_hashes)
                .expect("rebuild deve calcular snapshot canônico");
            assert_eq!(
                resp.mmr_root_hex,
                rebuilt.root.to_hex(),
                "raiz MMR em cache divergiu de rebuild() no registro {}",
                i + 1
            );
        }
    }

    // Mais sondas após 512 commits: ainda zero varreduras adicionais.
    let status_512 = engine
        .handle_command(creds, EvidentialIpcCommand::Status)
        .await;
    assert!(status_512.ok);
    assert_eq!(status_512.wal_len, 512);
    assert_eq!(status_512.mmr_len, 512);
    let get_last = engine
        .handle_command(
            creds,
            EvidentialIpcCommand::GetEvidence {
                record_hash_hex: record_hashes.last().unwrap().to_hex(),
            },
        )
        .await;
    assert!(get_last.ok);
    assert!(get_last.envelope.is_some());
    assert_eq!(
        engine.wal_full_scan_count(),
        1,
        "full_scan_count deve permanecer 1 após Status, Health, GetEvidence e 512 AppendEvidence"
    );

    // Verifica que o sidecar <wal_path>.meta.json corresponde exatamente ao WAL em disco.
    let actual_wal_len = std::fs::metadata(&wal_path).unwrap().len();
    let sidecar_bytes_before = std::fs::read(&meta_path)
        .expect("arquivo sidecar <wal_path>.meta.json deve existir após commits");
    let sidecar_meta: WalSidecarMeta =
        serde_json::from_slice(&sidecar_bytes_before).expect("sidecar deve ser JSON válido");
    assert_eq!(
        sidecar_meta,
        WalSidecarMeta {
            entry_count: 512,
            byte_len: actual_wal_len,
        }
    );

    // Falha de ancoragem não pode mutar WAL, sidecar nem cache de picos MMR.
    let wal_bytes_before_fail = std::fs::read(&wal_path).unwrap();
    switchable_anchor.fail_next.store(true, Ordering::Release);
    let failed_env = sample_envelope(
        b"sidecar-rec-fail",
        b"must-rollback",
        vec![prev_hash.unwrap()],
    );
    let failed_resp = engine
        .handle_command(
            creds,
            EvidentialIpcCommand::AppendEvidence {
                envelope: failed_env,
            },
        )
        .await;
    assert!(!failed_resp.ok);
    assert_eq!(failed_resp.code, CODE_ANCHOR_FAILED_WAL_ROLLED_BACK);
    assert_eq!(failed_resp.wal_len, 512);
    assert_eq!(failed_resp.mmr_len, 512);
    assert_eq!(failed_resp.mmr_root_hex, status_512.mmr_root_hex);
    assert_eq!(std::fs::read(&wal_path).unwrap(), wal_bytes_before_fail);
    assert_eq!(std::fs::read(&meta_path).unwrap(), sidecar_bytes_before);
    assert_eq!(engine.wal_full_scan_count(), 1);

    // Commit #513 após rollback mantém paridade exata com rebuild().
    switchable_anchor.fail_next.store(false, Ordering::Release);
    let env_513 = sample_envelope(b"sidecar-rec-513", b"payload-513", vec![prev_hash.unwrap()]);
    let hash_513 = env_513.record_hash;
    let resp_513 = engine
        .handle_command(
            creds,
            EvidentialIpcCommand::AppendEvidence { envelope: env_513 },
        )
        .await;
    assert!(resp_513.ok);
    assert_eq!(resp_513.wal_len, 513);
    assert_eq!(resp_513.mmr_len, 513);
    record_hashes.push(hash_513);
    prev_hash = Some(hash_513);
    let rebuilt_513 = arkhe_wormgraph::regenerate::rebuild(&record_hashes).unwrap();
    assert_eq!(resp_513.mmr_root_hex, rebuilt_513.root.to_hex());
    assert_eq!(engine.wal_full_scan_count(), 1);
    drop(engine);

    // Recuperação fail-closed 1: sidecar deletado antes da reinicialização.
    std::fs::remove_file(&meta_path).unwrap();
    let engine_reopened_deleted = EvidentialDaemonEngine::open(
        &wal_path,
        policy.clone(),
        Arc::clone(&signer) as Arc<dyn arkhe_evidential_daemon::protocol::DaemonReceiptSigner>,
        Arc::clone(&switchable_anchor) as Arc<dyn EvidenceAnchor>,
        anchor_pk_hex.clone(),
    )
    .await
    .unwrap();
    let scans_after_reopen = engine_reopened_deleted.wal_full_scan_count();
    let status_recovered = engine_reopened_deleted
        .handle_command(creds, EvidentialIpcCommand::Status)
        .await;
    assert!(status_recovered.ok);
    assert_eq!(status_recovered.wal_len, 513);
    assert_eq!(status_recovered.mmr_len, 513);
    assert_eq!(status_recovered.mmr_root_hex, rebuilt_513.root.to_hex());
    let recreated_meta: WalSidecarMeta =
        serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
    assert_eq!(
        recreated_meta,
        WalSidecarMeta {
            entry_count: 513,
            byte_len: std::fs::metadata(&wal_path).unwrap().len(),
        }
    );

    // Commit #514 após recuperação não dispara novas varreduras e mantém paridade MMR.
    let env_514 = sample_envelope(b"sidecar-rec-514", b"payload-514", vec![prev_hash.unwrap()]);
    let hash_514 = env_514.record_hash;
    let resp_514 = engine_reopened_deleted
        .handle_command(
            creds,
            EvidentialIpcCommand::AppendEvidence { envelope: env_514 },
        )
        .await;
    assert!(resp_514.ok);
    assert_eq!(resp_514.wal_len, 514);
    assert_eq!(resp_514.mmr_len, 514);
    record_hashes.push(hash_514);
    let rebuilt_514 = arkhe_wormgraph::regenerate::rebuild(&record_hashes).unwrap();
    assert_eq!(resp_514.mmr_root_hex, rebuilt_514.root.to_hex());
    assert_eq!(
        engine_reopened_deleted.wal_full_scan_count(),
        scans_after_reopen
    );
    drop(engine_reopened_deleted);

    // Recuperação fail-closed 2: sidecar obsoleto (byte_len/entry_count divergentes).
    let stale_meta = serde_json::to_vec(&WalSidecarMeta {
        entry_count: 1,
        byte_len: 12,
    })
    .unwrap();
    std::fs::write(&meta_path, stale_meta).unwrap();
    let engine_reopened_stale = EvidentialDaemonEngine::open(
        &wal_path,
        policy.clone(),
        Arc::clone(&signer) as Arc<dyn arkhe_evidential_daemon::protocol::DaemonReceiptSigner>,
        Arc::clone(&switchable_anchor) as Arc<dyn EvidenceAnchor>,
        anchor_pk_hex.clone(),
    )
    .await
    .unwrap();
    let status_stale_recovered = engine_reopened_stale
        .handle_command(creds, EvidentialIpcCommand::Status)
        .await;
    assert!(status_stale_recovered.ok);
    assert_eq!(status_stale_recovered.wal_len, 514);
    assert_eq!(status_stale_recovered.mmr_len, 514);
    assert_eq!(
        status_stale_recovered.mmr_root_hex,
        rebuilt_514.root.to_hex()
    );
    let repaired_meta: WalSidecarMeta =
        serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
    assert_eq!(
        repaired_meta,
        WalSidecarMeta {
            entry_count: 514,
            byte_len: std::fs::metadata(&wal_path).unwrap().len(),
        }
    );
    drop(engine_reopened_stale);

    // Recuperação fail-closed 3: sidecar corrompido (JSON inválido).
    std::fs::write(&meta_path, b"{corrupted-sidecar").unwrap();
    let engine_reopened_corrupt = EvidentialDaemonEngine::open(
        &wal_path,
        policy,
        Arc::clone(&signer) as Arc<dyn arkhe_evidential_daemon::protocol::DaemonReceiptSigner>,
        Arc::clone(&switchable_anchor) as Arc<dyn EvidenceAnchor>,
        anchor_pk_hex,
    )
    .await
    .unwrap();
    let status_corrupt_recovered = engine_reopened_corrupt
        .handle_command(creds, EvidentialIpcCommand::Status)
        .await;
    assert!(status_corrupt_recovered.ok);
    assert_eq!(status_corrupt_recovered.wal_len, 514);
    assert_eq!(status_corrupt_recovered.mmr_len, 514);
    assert_eq!(
        status_corrupt_recovered.mmr_root_hex,
        rebuilt_514.root.to_hex()
    );
}
