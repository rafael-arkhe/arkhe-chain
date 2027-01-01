//! Testes de integração fora do processo para isolamento evidencial no `arkhe-attestation-daemon`.
//!
//! Valida de ponta a ponta contra o binário real `arkhe-attestation-daemon`:
//! 1. Permissão `0o600` do socket Unix evidencial e separação física do razão de atestação.
//! 2. Autenticação `SO_PEERCRED` (UID e PID) rejeitando pares não autorizados em modo fail-closed.
//! 3. Imposição de chaves públicas `ML-DSA-65` (FIPS 204) pinadas nos recibos evidenciais e rejeição de adulteração.
//! 4. Rollback atômico do SQLite WAL quando a persistência de âncora falha antes do commit, além de durabilidade após reinício.

use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use arkhe_attestation_daemon::{
    send_evidential_ipc_command_pinned, EvidentialError, EvidentialIpcCommand,
    EvidentialSigningKey, SignedEvidentialReceipt, DEFAULT_IPC_READ_TIMEOUT,
    EVIDENTIAL_MLDSA65_PK_LEN, EVIDENTIAL_MLDSA65_SIG_LEN, MAX_EVIDENTIAL_IPC_LINE_BYTES,
};
use arkhe_core::{Digest32, WorkloadAttestationKind, WorkloadIdentity};
use arkhe_wormgraph::WormGraph;
use rusqlite::Connection;
use tempfile::TempDir;

struct EvidentialDaemonGuard {
    child: Child,
}

impl EvidentialDaemonGuard {
    #[allow(clippy::too_many_arguments)]
    fn spawn(
        attestation_socket: &Path,
        attestation_db: &Path,
        attestation_key: &Path,
        evidential_socket: &Path,
        evidential_db: &Path,
        evidential_key: &Path,
        evidential_anchor: &Path,
        allowed_uids: &[u32],
        allowed_pids: Option<&[i32]>,
    ) -> Self {
        let bin = env!("CARGO_BIN_EXE_arkhe-attestation-daemon");
        let mut cmd = Command::new(bin);
        cmd.args([
            "--socket",
            attestation_socket.to_str().expect("socket utf8"),
            "--db-path",
            attestation_db.to_str().expect("db utf8"),
            "--key-path",
            attestation_key.to_str().expect("key utf8"),
            "--evidential-socket",
            evidential_socket.to_str().expect("evidential socket utf8"),
            "--evidential-db-path",
            evidential_db.to_str().expect("evidential db utf8"),
            "--evidential-key-path",
            evidential_key.to_str().expect("evidential key utf8"),
            "--evidential-anchor-path",
            evidential_anchor.to_str().expect("evidential anchor utf8"),
        ]);
        for uid in allowed_uids {
            cmd.arg("--evidential-allowed-uid").arg(uid.to_string());
        }
        if let Some(pids) = allowed_pids {
            for pid in pids {
                cmd.arg("--evidential-allowed-pid").arg(pid.to_string());
            }
        }
        let child = cmd
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("falha ao iniciar arkhe-attestation-daemon");
        Self { child }
    }

    fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for EvidentialDaemonGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn current_uid(dir: &Path) -> u32 {
    std::fs::metadata(dir).expect("metadata do tempdir").uid()
}

fn current_pid() -> i32 {
    i32::try_from(std::process::id()).expect("pid cabe em i32")
}

fn sample_workload_identity(tag: &str) -> WorkloadIdentity {
    WorkloadIdentity::new(
        format!("spiffe://arkhe.local/ns/evidential/sa/{tag}"),
        Digest32::blake3(b"EV:WI:BIN", tag.as_bytes()),
        Some(Digest32::blake3(b"EV:WI:MODEL", tag.as_bytes())),
        WorkloadAttestationKind::Tee,
        Digest32::blake3(b"EV:WI:QUOTE", tag.as_bytes()),
    )
    .expect("WorkloadIdentity de teste válida")
}

async fn wait_for_socket(socket: &Path) {
    for _ in 0..80 {
        if tokio::net::UnixStream::connect(socket).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!(
        "socket Unix evidencial não ficou pronto a tempo em {}",
        socket.display()
    );
}

#[tokio::test]
async fn so_peercred_rejects_unauthorized_uid_and_pid_out_of_process() {
    let tmp = TempDir::new().expect("tempdir");
    let my_uid = current_uid(tmp.path());
    let my_pid = current_pid();

    // 1. UID não autorizado -> SO_PEERCRED rejeita fail-closed.
    {
        let att_sock = tmp.path().join("att-uid.sock");
        let att_db = tmp.path().join("att-uid.sqlite");
        let att_key = tmp.path().join("att-uid.key");
        let ev_sock = tmp.path().join("ev-uid.sock");
        let ev_db = tmp.path().join("ev-uid.sqlite");
        let ev_key = tmp.path().join("ev-uid.mldsa65");
        let ev_anchor = tmp.path().join("ev-uid.anchor");

        let daemon = EvidentialDaemonGuard::spawn(
            &att_sock,
            &att_db,
            &att_key,
            &ev_sock,
            &ev_db,
            &ev_key,
            &ev_anchor,
            &[my_uid.saturating_add(1)],
            None,
        );
        wait_for_socket(&ev_sock).await;

        let mode = std::fs::metadata(&ev_sock)
            .expect("metadata do socket evidencial")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "socket evidencial deve ter permissão 0o600");

        let resp = send_evidential_ipc_command_pinned(&ev_sock, &EvidentialIpcCommand::Health, &[])
            .await
            .expect("daemon deve responder JSON fail-closed para UID não autorizado");
        assert!(!resp.ok, "UID não autorizado jamais deve ser aceito");
        let err = resp.error.unwrap_or_default();
        assert!(
            err.contains("SO_PEERCRED"),
            "erro deve citar SO_PEERCRED, obtido: {err}"
        );
        daemon.stop();
    }

    // 2. UID autorizado mas PID divergente -> SO_PEERCRED rejeita fail-closed.
    {
        let att_sock = tmp.path().join("att-pid.sock");
        let att_db = tmp.path().join("att-pid.sqlite");
        let att_key = tmp.path().join("att-pid.key");
        let ev_sock = tmp.path().join("ev-pid.sock");
        let ev_db = tmp.path().join("ev-pid.sqlite");
        let ev_key = tmp.path().join("ev-pid.mldsa65");
        let ev_anchor = tmp.path().join("ev-pid.anchor");

        let wrong_pid = if my_pid == 1 { 2 } else { 1 };
        let daemon = EvidentialDaemonGuard::spawn(
            &att_sock,
            &att_db,
            &att_key,
            &ev_sock,
            &ev_db,
            &ev_key,
            &ev_anchor,
            &[my_uid],
            Some(&[wrong_pid]),
        );
        wait_for_socket(&ev_sock).await;

        let resp = send_evidential_ipc_command_pinned(&ev_sock, &EvidentialIpcCommand::Health, &[])
            .await
            .expect("daemon deve responder JSON fail-closed para PID não autorizado");
        assert!(!resp.ok, "PID não autorizado jamais deve ser aceito");
        let err = resp.error.unwrap_or_default();
        assert!(
            err.contains("SO_PEERCRED"),
            "erro deve citar SO_PEERCRED, obtido: {err}"
        );
        daemon.stop();
    }

    // 3. UID e PID autorizados -> aceito.
    {
        let att_sock = tmp.path().join("att-ok.sock");
        let att_db = tmp.path().join("att-ok.sqlite");
        let att_key = tmp.path().join("att-ok.key");
        let ev_sock = tmp.path().join("ev-ok.sock");
        let ev_db = tmp.path().join("ev-ok.sqlite");
        let ev_key = tmp.path().join("ev-ok.mldsa65");
        let ev_anchor = tmp.path().join("ev-ok.anchor");

        let daemon = EvidentialDaemonGuard::spawn(
            &att_sock,
            &att_db,
            &att_key,
            &ev_sock,
            &ev_db,
            &ev_key,
            &ev_anchor,
            &[my_uid],
            Some(&[my_pid]),
        );
        wait_for_socket(&ev_sock).await;

        let resp = send_evidential_ipc_command_pinned(&ev_sock, &EvidentialIpcCommand::Health, &[])
            .await
            .expect("par autorizado deve receber resposta Health");
        assert!(
            resp.ok,
            "Health deve retornar ok=true para UID/PID autorizados"
        );
        daemon.stop();
    }
}

#[tokio::test]
async fn pinned_mldsa65_key_enforcement_and_tamper_rejection_out_of_process() {
    let tmp = TempDir::new().expect("tempdir");
    let my_uid = current_uid(tmp.path());
    let my_pid = current_pid();

    let att_sock = tmp.path().join("att-pqc.sock");
    let att_db = tmp.path().join("att-pqc.sqlite");
    let att_key = tmp.path().join("att-pqc.key");
    let ev_sock = tmp.path().join("ev-pqc.sock");
    let ev_db = tmp.path().join("ev-pqc.sqlite");
    let ev_key = tmp.path().join("ev-pqc.mldsa65");
    let ev_anchor = tmp.path().join("ev-pqc.anchor");

    let daemon = EvidentialDaemonGuard::spawn(
        &att_sock,
        &att_db,
        &att_key,
        &ev_sock,
        &ev_db,
        &ev_key,
        &ev_anchor,
        &[my_uid],
        Some(&[my_pid]),
    );
    wait_for_socket(&ev_sock).await;

    let pk_resp =
        send_evidential_ipc_command_pinned(&ev_sock, &EvidentialIpcCommand::GetPublicKey, &[])
            .await
            .expect("GetPublicKey deve responder");
    assert!(pk_resp.ok);
    let pinned_pk = hex::decode(
        pk_resp
            .mldsa65_public_key_hex
            .expect("chave pública ML-DSA-65 ausente"),
    )
    .expect("hex válido");
    assert_eq!(pinned_pk.len(), EVIDENTIAL_MLDSA65_PK_LEN);

    let env1 = WormGraph::build_canonical_envelope(
        "EvidentialIsolationTest",
        Digest32::blake3(b"EV:SUBJ", b"pqc-1"),
        Digest32::blake3(b"EV:PAY", b"payload-1"),
        Some(Digest32::blake3(b"EV:POL", b"strict-v1")),
        vec![],
    );

    let wi1 = sample_workload_identity("pqc-1");

    // 1. Chave pinada correta -> aceita e recibo ML-DSA-65 verifica com WorkloadIdentity vinculada.
    let ok_resp = send_evidential_ipc_command_pinned(
        &ev_sock,
        &EvidentialIpcCommand::Append {
            envelope: env1.clone(),
            workload_identity: Some(wi1.clone()),
        },
        std::slice::from_ref(&pinned_pk),
    )
    .await
    .expect("append com chave pinada correta deve passar");
    assert!(ok_resp.ok);
    let receipt = ok_resp.receipt.expect("recibo assinado ausente");
    assert_eq!(receipt.record_hash, env1.record_hash);
    assert_eq!(receipt.workload_identity, wi1);
    assert_eq!(receipt.leaf_index, 0);
    assert_eq!(receipt.mmr_len, 1);
    assert_eq!(
        hex::decode(&receipt.signature_hex).expect("sig hex").len(),
        EVIDENTIAL_MLDSA65_SIG_LEN
    );

    // 2. Chave pinada divergente -> cliente rejeita fail-closed (UntrustedPublicKey).
    let wrong_key = EvidentialSigningKey::generate().expect("gerar chave ML-DSA-65 alternativa");
    let env2 = WormGraph::build_canonical_envelope(
        "EvidentialIsolationTest",
        Digest32::blake3(b"EV:SUBJ", b"pqc-2"),
        Digest32::blake3(b"EV:PAY", b"payload-2"),
        None,
        vec![env1.record_hash],
    );
    let wrong_pin_err = send_evidential_ipc_command_pinned(
        &ev_sock,
        &EvidentialIpcCommand::Append {
            envelope: env2,
            workload_identity: Some(sample_workload_identity("pqc-2")),
        },
        &[wrong_key.public_key_bytes()],
    )
    .await
    .expect_err("chave pinada divergente deve ser rejeitada");
    assert!(
        matches!(wrong_pin_err, EvidentialError::UntrustedPublicKey),
        "esperado UntrustedPublicKey, obtido: {wrong_pin_err:?}"
    );

    // 3. Lista vazia de chaves pinadas -> rejeitada fail-closed.
    assert!(matches!(
        receipt.verify_with_pinned_keys(&[]),
        Err(EvidentialError::UntrustedPublicKey)
    ));

    // 4. Adulteração do recibo após assinatura -> falha na verificação ML-DSA-65.
    let mut tampered = receipt.clone();
    tampered.mmr_root.0[0] ^= 0xFF;
    assert!(matches!(
        tampered.verify_with_pinned_keys(std::slice::from_ref(&pinned_pk)),
        Err(EvidentialError::InvalidSignature(_))
    ));

    // 5. Separação física dos bancos SQLite (attestation ledger vs evidential WAL).
    assert_ne!(att_db, ev_db);
    let att_conn = Connection::open(&att_db).expect("abrir attestation db");
    let ev_tables_in_att: i64 = att_conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='evidential_records'",
            [],
            |r| r.get(0),
        )
        .expect("consulta sqlite_master");
    assert_eq!(
        ev_tables_in_att, 0,
        "tabela evidencial não pode contaminar o banco de atestação"
    );

    daemon.stop();
}

#[tokio::test]
async fn anchor_before_wal_rollback_and_restart_durability_out_of_process() {
    let tmp = TempDir::new().expect("tempdir");
    let my_uid = current_uid(tmp.path());
    let my_pid = current_pid();

    let att_sock = tmp.path().join("att-wal.sock");
    let att_db = tmp.path().join("att-wal.sqlite");
    let att_key = tmp.path().join("att-wal.key");
    let ev_sock = tmp.path().join("ev-wal.sock");
    let ev_db = tmp.path().join("ev-wal.sqlite");
    let ev_key = tmp.path().join("ev-wal.mldsa65");

    // Aponta --evidential-anchor-path para um diretório existente -> escrita de âncora falha (EISDIR).
    let broken_anchor_dir = tmp.path().join("broken-anchor-dir");
    std::fs::create_dir_all(&broken_anchor_dir).expect("criar diretório de âncora inválida");

    let daemon_fail = EvidentialDaemonGuard::spawn(
        &att_sock,
        &att_db,
        &att_key,
        &ev_sock,
        &ev_db,
        &ev_key,
        &broken_anchor_dir,
        &[my_uid],
        Some(&[my_pid]),
    );
    wait_for_socket(&ev_sock).await;

    let pk_resp =
        send_evidential_ipc_command_pinned(&ev_sock, &EvidentialIpcCommand::GetPublicKey, &[])
            .await
            .expect("GetPublicKey");
    let pinned_pk = hex::decode(pk_resp.mldsa65_public_key_hex.expect("pk")).expect("hex");

    let rolled_back_env = WormGraph::build_canonical_envelope(
        "AnchorRollbackEvent",
        Digest32::blake3(b"EV:SUBJ", b"rollback-1"),
        Digest32::blake3(b"EV:PAY", b"rollback-payload"),
        None,
        vec![],
    );

    let fail_resp = send_evidential_ipc_command_pinned(
        &ev_sock,
        &EvidentialIpcCommand::Append {
            envelope: rolled_back_env.clone(),
            workload_identity: Some(sample_workload_identity("rollback-1")),
        },
        std::slice::from_ref(&pinned_pk),
    )
    .await
    .expect("resposta JSON de erro ao falhar âncora");
    assert!(
        !fail_resp.ok,
        "append deve falhar quando persistência de âncora falha"
    );
    let err_msg = fail_resp.error.unwrap_or_default();
    assert!(
        err_msg.contains("âncora") || err_msg.contains("anchor"),
        "mensagem de erro deve indicar falha de âncora, obtido: {err_msg}"
    );

    // SQLite WAL deve ter sofrido rollback atômico (0 registros persistidos).
    let ev_conn = Connection::open(&ev_db).expect("abrir evidential WAL");
    let row_count: i64 = ev_conn
        .query_row("SELECT COUNT(*) FROM evidential_records", [], |r| r.get(0))
        .expect("contar evidential_records");
    assert_eq!(
        row_count, 0,
        "SQLite WAL deve fazer rollback atômico quando a âncora falha"
    );
    drop(ev_conn);

    // WormGraph em memória também não pode reter o registro abortado.
    let get_after_fail = send_evidential_ipc_command_pinned(
        &ev_sock,
        &EvidentialIpcCommand::Get {
            record_hash: rolled_back_env.record_hash,
        },
        std::slice::from_ref(&pinned_pk),
    )
    .await
    .expect("Get após rollback");
    assert!(get_after_fail.ok);
    assert!(get_after_fail.envelope.is_none());
    assert_eq!(get_after_fail.mmr_len, Some(0));

    daemon_fail.stop();

    // Reinicia daemon com caminho de âncora gravável -> persistência e reidratação funcionam.
    let valid_anchor_file = tmp.path().join("ev-wal.anchor");
    let daemon_ok = EvidentialDaemonGuard::spawn(
        &att_sock,
        &att_db,
        &att_key,
        &ev_sock,
        &ev_db,
        &ev_key,
        &valid_anchor_file,
        &[my_uid],
        Some(&[my_pid]),
    );
    wait_for_socket(&ev_sock).await;

    let pk_after_restart =
        send_evidential_ipc_command_pinned(&ev_sock, &EvidentialIpcCommand::GetPublicKey, &[])
            .await
            .expect("GetPublicKey após reinício");
    assert_eq!(
        hex::decode(pk_after_restart.mldsa65_public_key_hex.expect("pk")).expect("hex"),
        pinned_pk,
        "chave pública ML-DSA-65 deve persistir entre reinícios do daemon"
    );

    let root_resp = send_evidential_ipc_command_pinned(
        &ev_sock,
        &EvidentialIpcCommand::Append {
            envelope: rolled_back_env.clone(),
            workload_identity: Some(sample_workload_identity("rollback-1")),
        },
        std::slice::from_ref(&pinned_pk),
    )
    .await
    .expect("append com âncora válida");
    assert!(root_resp.ok);
    let root_receipt = root_resp.receipt.expect("recibo root");
    assert_eq!(root_receipt.leaf_index, 0);

    let child_env = WormGraph::build_canonical_envelope(
        "AnchorRollbackChild",
        Digest32::blake3(b"EV:SUBJ", b"child-2"),
        Digest32::blake3(b"EV:PAY", b"child-payload"),
        None,
        vec![rolled_back_env.record_hash],
    );
    let child_resp = send_evidential_ipc_command_pinned(
        &ev_sock,
        &EvidentialIpcCommand::Append {
            envelope: child_env.clone(),
            workload_identity: Some(sample_workload_identity("child-2")),
        },
        std::slice::from_ref(&pinned_pk),
    )
    .await
    .expect("append filho com âncora válida");
    assert!(child_resp.ok);
    assert_eq!(child_resp.receipt.expect("recibo child").leaf_index, 1);

    let anchor_contents =
        std::fs::read_to_string(&valid_anchor_file).expect("ler arquivo de âncora");
    assert!(anchor_contents.contains(&rolled_back_env.record_hash.to_hex()));
    assert!(anchor_contents.contains(&child_env.record_hash.to_hex()));

    daemon_ok.stop();

    // Segundo reinício confirma reidratação do WormGraph a partir do SQLite WAL.
    let daemon_rehydrated = EvidentialDaemonGuard::spawn(
        &att_sock,
        &att_db,
        &att_key,
        &ev_sock,
        &ev_db,
        &ev_key,
        &valid_anchor_file,
        &[my_uid],
        Some(&[my_pid]),
    );
    wait_for_socket(&ev_sock).await;

    let loaded_child = send_evidential_ipc_command_pinned(
        &ev_sock,
        &EvidentialIpcCommand::Get {
            record_hash: child_env.record_hash,
        },
        std::slice::from_ref(&pinned_pk),
    )
    .await
    .expect("Get após reinício");
    assert!(loaded_child.ok);
    assert_eq!(loaded_child.envelope, Some(child_env));
    assert_eq!(loaded_child.mmr_len, Some(2));

    daemon_rehydrated.stop();
}

#[tokio::test]
async fn reconciles_orphaned_anchor_on_restart_out_of_process() {
    use arkhe_attestation_daemon::{AnchorPersistence, FileAnchorStore};

    let tmp = TempDir::new().expect("tempdir");
    let my_uid = current_uid(tmp.path());
    let my_pid = current_pid();

    let att_sock = tmp.path().join("att-rec.sock");
    let att_db = tmp.path().join("att-rec.sqlite");
    let att_key = tmp.path().join("att-rec.key");
    let ev_sock = tmp.path().join("ev-rec.sock");
    let ev_db = tmp.path().join("ev-rec.sqlite");
    let ev_key = tmp.path().join("ev-rec.mldsa65");
    let ev_anchor = tmp.path().join("ev-rec.anchor");

    let daemon1 = EvidentialDaemonGuard::spawn(
        &att_sock,
        &att_db,
        &att_key,
        &ev_sock,
        &ev_db,
        &ev_key,
        &ev_anchor,
        &[my_uid],
        Some(&[my_pid]),
    );
    wait_for_socket(&ev_sock).await;

    let pk_resp =
        send_evidential_ipc_command_pinned(&ev_sock, &EvidentialIpcCommand::GetPublicKey, &[])
            .await
            .expect("GetPublicKey");
    let pinned_pk = hex::decode(pk_resp.mldsa65_public_key_hex.expect("pk")).expect("hex");

    let env1 = WormGraph::build_canonical_envelope(
        "AnchorReconcileEvent",
        Digest32::blake3(b"EV:SUBJ", b"reconcile-1"),
        Digest32::blake3(b"EV:PAY", b"payload-1"),
        None,
        vec![],
    );
    let r1 = send_evidential_ipc_command_pinned(
        &ev_sock,
        &EvidentialIpcCommand::Append {
            envelope: env1.clone(),
            workload_identity: Some(sample_workload_identity("reconcile-1")),
        },
        std::slice::from_ref(&pinned_pk),
    )
    .await
    .expect("append inicial");
    assert!(r1.ok);
    daemon1.stop();

    // Simula queda entre `FileAnchorStore::persist_anchor` (leaf_index=1) e `tx.commit()` no SQLite WAL.
    let anchor_store = FileAnchorStore::new(ev_anchor.clone());
    let orphan_hash = Digest32::blake3(b"EV:ORPHAN", b"uncommitted-leaf-1");
    let orphan_root = Digest32::blake3(b"EV:ORPHAN-ROOT", b"uncommitted-leaf-1");
    anchor_store
        .persist_anchor(orphan_hash, orphan_root, 1)
        .expect("gravar âncora órfã simulada");

    let before_lines: Vec<String> = std::fs::read_to_string(&ev_anchor)
        .expect("ler âncora antes do reinício")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(String::from)
        .collect();
    assert_eq!(before_lines.len(), 2);

    // Reinicia daemon: deve reconciliar a âncora órfã contra o SQLite WAL comprometido (1 folha).
    let daemon2 = EvidentialDaemonGuard::spawn(
        &att_sock,
        &att_db,
        &att_key,
        &ev_sock,
        &ev_db,
        &ev_key,
        &ev_anchor,
        &[my_uid],
        Some(&[my_pid]),
    );
    wait_for_socket(&ev_sock).await;

    let after_lines: Vec<String> = std::fs::read_to_string(&ev_anchor)
        .expect("ler âncora após reinício")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(String::from)
        .collect();
    assert_eq!(
        after_lines.len(),
        1,
        "reconciliação na inicialização deve remover âncora órfã"
    );
    assert!(after_lines[0].contains(&env1.record_hash.to_hex()));
    assert!(!after_lines[0].contains(&orphan_hash.to_hex()));

    // Novo append após reconciliação deve ter sucesso.
    let env2 = WormGraph::build_canonical_envelope(
        "AnchorReconcileEvent",
        Digest32::blake3(b"EV:SUBJ", b"reconcile-2"),
        Digest32::blake3(b"EV:PAY", b"payload-2"),
        None,
        vec![env1.record_hash],
    );
    let r2 = send_evidential_ipc_command_pinned(
        &ev_sock,
        &EvidentialIpcCommand::Append {
            envelope: env2.clone(),
            workload_identity: Some(sample_workload_identity("reconcile-2")),
        },
        std::slice::from_ref(&pinned_pk),
    )
    .await
    .expect("append após reconciliação");
    assert!(r2.ok);
    assert_eq!(r2.receipt.expect("recibo").leaf_index, 1);

    daemon2.stop();
}

#[tokio::test]
async fn rejects_evidential_receipt_without_bound_workload_identity() {
    use arkhe_attestation_daemon::EvidentialIpcResponse;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    async fn send_raw_ipc_json(socket: &Path, raw_json: &str) -> EvidentialIpcResponse {
        let mut stream = UnixStream::connect(socket)
            .await
            .expect("conectar ao socket evidencial");
        stream
            .write_all(raw_json.as_bytes())
            .await
            .expect("enviar JSON bruto");
        stream.write_all(b"\n").await.expect("enviar newline");
        stream.shutdown().await.expect("encerrar escrita");
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.expect("ler resposta");
        serde_json::from_str(line.trim()).expect("desserializar EvidentialIpcResponse")
    }

    let tmp = TempDir::new().expect("tempdir");
    let my_uid = current_uid(tmp.path());
    let my_pid = current_pid();

    let att_sock = tmp.path().join("att-wi.sock");
    let att_db = tmp.path().join("att-wi.sqlite");
    let att_key = tmp.path().join("att-wi.key");
    let ev_sock = tmp.path().join("ev-wi.sock");
    let ev_db = tmp.path().join("ev-wi.sqlite");
    let ev_key = tmp.path().join("ev-wi.mldsa65");
    let ev_anchor = tmp.path().join("ev-wi.anchor");

    let daemon = EvidentialDaemonGuard::spawn(
        &att_sock,
        &att_db,
        &att_key,
        &ev_sock,
        &ev_db,
        &ev_key,
        &ev_anchor,
        &[my_uid],
        Some(&[my_pid]),
    );
    wait_for_socket(&ev_sock).await;

    let pk_resp =
        send_evidential_ipc_command_pinned(&ev_sock, &EvidentialIpcCommand::GetPublicKey, &[])
            .await
            .expect("GetPublicKey deve responder");
    assert!(pk_resp.ok);
    let pinned_pk = hex::decode(
        pk_resp
            .mldsa65_public_key_hex
            .expect("chave pública ML-DSA-65 ausente"),
    )
    .expect("hex válido");

    let env = WormGraph::build_canonical_envelope(
        "WorkloadIdentityGuardrailTest",
        Digest32::blake3(b"EV:SUBJ", b"wi-missing-1"),
        Digest32::blake3(b"EV:PAY", b"wi-payload-1"),
        None,
        vec![],
    );

    // 1. Append sem WorkloadIdentity -> rejeitado fail-closed sem emitir recibo nem gravar WAL/MMR.
    let missing_resp = send_evidential_ipc_command_pinned(
        &ev_sock,
        &EvidentialIpcCommand::Append {
            envelope: env.clone(),
            workload_identity: None,
        },
        std::slice::from_ref(&pinned_pk),
    )
    .await
    .expect("daemon deve responder JSON fail-closed quando WorkloadIdentity está ausente");
    assert!(
        !missing_resp.ok,
        "recibo evidencial jamais pode ser emitido sem WorkloadIdentity vinculada"
    );
    assert!(missing_resp.receipt.is_none());
    let missing_err = missing_resp.error.unwrap_or_default();
    assert!(
        missing_err.contains("WorkloadIdentity"),
        "mensagem de erro deve citar WorkloadIdentity, obtido: {missing_err}"
    );

    // 2. Pedido IPC bruto com metadados livres/desconhecidos de origem -> rejeitado fail-closed (`deny_unknown_fields`).
    let free_meta_json = serde_json::json!({
        "command": "append",
        "envelope": env,
        "origin": "telemetry-free-text",
        "workload_identity": sample_workload_identity("free-meta"),
    })
    .to_string();
    let free_meta_resp = send_raw_ipc_json(&ev_sock, &free_meta_json).await;
    assert!(
        !free_meta_resp.ok && free_meta_resp.receipt.is_none(),
        "metadados livres de origem não podem ser aceitos no comando IPC evidencial"
    );

    // 3. Append com WorkloadIdentity inválida (digest de atestação zero) -> rejeitado fail-closed.
    let zero_quote_wi = WorkloadIdentity {
        workload_id: "spiffe://arkhe.local/ns/prod/sa/unattested".into(),
        binary_digest: Digest32::blake3(b"EV:WI:BIN", b"bin-1"),
        model_digest: None,
        attestation_kind: WorkloadAttestationKind::Tee,
        attestation_quote_digest: Digest32::ZERO,
    };
    let invalid_resp = send_evidential_ipc_command_pinned(
        &ev_sock,
        &EvidentialIpcCommand::Append {
            envelope: env.clone(),
            workload_identity: Some(zero_quote_wi),
        },
        std::slice::from_ref(&pinned_pk),
    )
    .await
    .expect("daemon deve responder JSON fail-closed para WorkloadIdentity com quote zero");
    assert!(
        !invalid_resp.ok,
        "WorkloadIdentity sem quote criptográfico não pode ser aceita"
    );
    assert!(invalid_resp.receipt.is_none());

    // WAL e WormGraph devem permanecer completamente vazios após rejeições.
    let ev_conn = Connection::open(&ev_db).expect("abrir evidential WAL");
    let row_count: i64 = ev_conn
        .query_row("SELECT COUNT(*) FROM evidential_records", [], |r| r.get(0))
        .expect("contar evidential_records");
    assert_eq!(row_count, 0, "nenhum registro deve ser persistido no WAL");
    drop(ev_conn);

    let health_resp =
        send_evidential_ipc_command_pinned(&ev_sock, &EvidentialIpcCommand::Health, &[])
            .await
            .expect("Health");
    assert_eq!(health_resp.mmr_len, Some(0));

    // 4. Append com WorkloadIdentity válida -> emitido e assinado sobre a WorkloadIdentity.
    let valid_wi = sample_workload_identity("bound-worker-1");
    let ok_resp = send_evidential_ipc_command_pinned(
        &ev_sock,
        &EvidentialIpcCommand::Append {
            envelope: env.clone(),
            workload_identity: Some(valid_wi.clone()),
        },
        std::slice::from_ref(&pinned_pk),
    )
    .await
    .expect("append com WorkloadIdentity válida deve ter sucesso");
    assert!(ok_resp.ok);
    let receipt = ok_resp.receipt.expect("recibo assinado esperado");
    assert_eq!(receipt.workload_identity, valid_wi);
    assert!(receipt
        .verify_with_pinned_keys_and_workload(std::slice::from_ref(&pinned_pk), &valid_wi)
        .is_ok());

    // 5. Reenvio idempotente do mesmo envelope com `WorkloadIdentity` divergente -> falha fechado.
    let divergent_wi = sample_workload_identity("bound-worker-other");
    let mismatch_resp = send_evidential_ipc_command_pinned(
        &ev_sock,
        &EvidentialIpcCommand::Append {
            envelope: env,
            workload_identity: Some(divergent_wi.clone()),
        },
        std::slice::from_ref(&pinned_pk),
    )
    .await
    .expect("resposta JSON fail-closed para WorkloadIdentity divergente");
    assert!(!mismatch_resp.ok && mismatch_resp.receipt.is_none());

    // 6. Recibo JSON sem o campo `workload_identity` é rejeitado na desserialização.
    let mut receipt_json = serde_json::to_value(&receipt).expect("serializar recibo");
    receipt_json
        .as_object_mut()
        .expect("objeto JSON")
        .remove("workload_identity");
    assert!(
        serde_json::from_value::<SignedEvidentialReceipt>(receipt_json).is_err(),
        "SignedEvidentialReceipt sem workload_identity deve falhar na desserialização"
    );

    // 7. Adulteração da WorkloadIdentity após assinatura -> falha na verificação ML-DSA-65.
    let mut tampered_wi = receipt.clone();
    tampered_wi.workload_identity.workload_id =
        "spiffe://arkhe.local/ns/evidential/sa/spoofed".into();
    assert!(matches!(
        tampered_wi.verify_with_pinned_keys(std::slice::from_ref(&pinned_pk)),
        Err(EvidentialError::InvalidSignature(_))
    ));

    // 8. WorkloadIdentity invalidada (quote zero) -> falha fechada antes mesmo da assinatura.
    let mut unbound_wi = receipt.clone();
    unbound_wi.workload_identity.attestation_quote_digest = Digest32::ZERO;
    assert!(matches!(
        unbound_wi.verify_with_pinned_keys(std::slice::from_ref(&pinned_pk)),
        Err(EvidentialError::InvalidWorkloadIdentity(_))
    ));

    // 9. Divergência de WorkloadIdentity esperada na verificação offline -> WorkloadIdentityMismatch.
    assert!(matches!(
        receipt
            .verify_with_pinned_keys_and_workload(std::slice::from_ref(&pinned_pk), &divergent_wi),
        Err(EvidentialError::WorkloadIdentityMismatch)
    ));

    daemon.stop();
}

#[tokio::test(flavor = "current_thread")]
async fn evidential_append_scales_sublinearly_and_does_not_starve_tokio_workers() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Instant;

    use arkhe_attestation_daemon::{
        AnchorPersistence, EvidentialPersistenceEnvelope, EvidentialService,
    };
    use arkhe_mmr::Mmr;
    use rusqlite::params;

    struct BarrierAnchorStore {
        started: AtomicBool,
        gate: (Mutex<bool>, Condvar),
    }

    impl BarrierAnchorStore {
        fn new() -> Self {
            Self {
                started: AtomicBool::new(false),
                gate: (Mutex::new(false), Condvar::new()),
            }
        }

        fn release(&self) {
            let (lock, cvar) = &self.gate;
            let mut released = lock.lock().expect("lock gate");
            *released = true;
            cvar.notify_all();
        }
    }

    impl AnchorPersistence for BarrierAnchorStore {
        fn persist_anchor(
            &self,
            _record_hash: Digest32,
            mmr_root: Digest32,
            leaf_index: usize,
        ) -> Result<String, String> {
            self.started.store(true, Ordering::SeqCst);
            let (lock, cvar) = &self.gate;
            let guard = lock.lock().expect("lock gate");
            let (guard, timeout_res) = cvar
                .wait_timeout_while(guard, Duration::from_secs(2), |released| !*released)
                .expect("wait_timeout_while");
            if !*guard || timeout_res.timed_out() {
                return Err(
                    "timeout aguardando liberação de tarefa Tokio concorrente (worker bloqueado)"
                        .into(),
                );
            }
            Ok(format!("barrier-anchor:{leaf_index}:{}", mmr_root.to_hex()))
        }
    }

    struct TimingAnchorStore {
        append_started_at: Mutex<Option<Instant>>,
        pre_anchor_total: Mutex<Duration>,
    }

    impl TimingAnchorStore {
        fn new() -> Self {
            Self {
                append_started_at: Mutex::new(None),
                pre_anchor_total: Mutex::new(Duration::ZERO),
            }
        }

        fn mark_append_start(&self) {
            *self.append_started_at.lock().expect("lock start") = Some(Instant::now());
        }

        fn take_pre_anchor_total(&self) -> Duration {
            let mut total = self.pre_anchor_total.lock().expect("lock total");
            let out = *total;
            *total = Duration::ZERO;
            out
        }
    }

    impl AnchorPersistence for TimingAnchorStore {
        fn persist_anchor(
            &self,
            _record_hash: Digest32,
            mmr_root: Digest32,
            leaf_index: usize,
        ) -> Result<String, String> {
            if let Some(started) = self.append_started_at.lock().expect("lock start").take() {
                *self.pre_anchor_total.lock().expect("lock total") += started.elapsed();
            }
            Ok(format!("timing-anchor:{leaf_index}:{}", mmr_root.to_hex()))
        }
    }

    fn seed_evidential_wal(db_path: &Path, count: usize) -> (Mmr, Digest32) {
        let mut conn = Connection::open(db_path).expect("abrir SQLite WAL para seed");
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS evidential_records (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 record_hash TEXT UNIQUE NOT NULL,
                 envelope_json TEXT NOT NULL,
                 workload_identity_json TEXT NOT NULL,
                 mmr_root TEXT NOT NULL,
                 leaf_index INTEGER NOT NULL,
                 anchor_ref TEXT NOT NULL
             );",
        )
        .expect("criar esquema WAL");

        let wi = sample_workload_identity("seed-worker");
        let wi_json = serde_json::to_string(&wi).expect("serializar wi");
        let mut mmr = Mmr::new();
        let mut last_hash = Digest32::ZERO;

        let tx = conn.transaction().expect("abrir transação seed");
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO evidential_records
                        (record_hash, envelope_json, workload_identity_json, mmr_root, leaf_index, anchor_ref)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )
                .expect("preparar insert seed");
            for idx in 0..count {
                let tag = format!("seed-{idx}");
                let env = WormGraph::build_canonical_envelope(
                    "SublinearScaleSeed",
                    Digest32::blake3(b"EV:SCALE:SUBJ", tag.as_bytes()),
                    Digest32::blake3(b"EV:SCALE:PAY", tag.as_bytes()),
                    None,
                    vec![],
                );
                mmr.append(env.record_hash.0);
                let root = Digest32(mmr.root());
                let env_json = serde_json::to_string(&env).expect("serializar envelope");
                let anchor_ref = format!("seed-anchor:{idx}:{}", root.to_hex());
                stmt.execute(params![
                    env.record_hash.to_hex(),
                    env_json,
                    &wi_json,
                    root.to_hex(),
                    i64::try_from(idx).expect("idx cabe em i64"),
                    anchor_ref,
                ])
                .expect("inserir linha seed");
                last_hash = env.record_hash;
            }
        }
        tx.commit().expect("commit seed");
        (mmr, last_hash)
    }

    let tmp = TempDir::new().expect("tempdir");

    // 1. Validação de isolamento de I/O bloqueante (current_thread) e backpressure fail-closed.
    assert!(
        matches!(
            EvidentialPersistenceEnvelope::new(0),
            Err(EvidentialError::InvalidPersistenceEnvelope(_))
        ),
        "max_in_flight == 0 deve falhar fechado"
    );

    let barrier_anchor = Arc::new(BarrierAnchorStore::new());
    let svc_barrier = Arc::new(
        EvidentialService::open_with_envelope(
            &tmp.path().join("barrier.sqlite"),
            EvidentialSigningKey::generate().expect("keygen"),
            Arc::clone(&barrier_anchor) as Arc<dyn AnchorPersistence>,
            EvidentialPersistenceEnvelope::new(1).expect("envelope válido"),
        )
        .await
        .expect("abrir serviço com BarrierAnchorStore"),
    );

    let env_blocking = WormGraph::build_canonical_envelope(
        "BlockingOffloadCheck",
        Digest32::blake3(b"EV:OFFLOAD:SUBJ", b"1"),
        Digest32::blake3(b"EV:OFFLOAD:PAY", b"1"),
        None,
        vec![],
    );
    let env_overflow = WormGraph::build_canonical_envelope(
        "BlockingOffloadOverflow",
        Digest32::blake3(b"EV:OFFLOAD:SUBJ", b"2"),
        Digest32::blake3(b"EV:OFFLOAD:PAY", b"2"),
        None,
        vec![],
    );

    let svc_bg = Arc::clone(&svc_barrier);
    let append_task = tokio::spawn(async move {
        svc_bg
            .append(env_blocking, Some(sample_workload_identity("offload-1")))
            .await
    });

    // Aguarda a thread bloqueante entrar em `persist_anchor` enquanto o worker único Tokio segue livre.
    let mut observed_start = false;
    for _ in 0..100 {
        if barrier_anchor.started.load(Ordering::SeqCst) {
            observed_start = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        observed_start,
        "persist_anchor deve iniciar na thread dedicada sem travar o worker Tokio"
    );

    // Enquanto `persist_anchor` bloqueia, o runtime Tokio single-thread continua executando timers
    // e a segunda chamada concorrente acima de `max_in_flight = 1` falha fechada com QueueSaturated.
    let mut worker_ticks = 0usize;
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        worker_ticks += 1;
    }
    assert_eq!(
        worker_ticks, 5,
        "worker Tokio não pode sofrer starvation durante I/O síncrono de persistência"
    );

    let saturated = svc_barrier
        .append(env_overflow, Some(sample_workload_identity("offload-2")))
        .await;
    assert!(
        matches!(saturated, Err(EvidentialError::QueueSaturated { max_in_flight: 1 })),
        "fila saturada deve falhar fechada com QueueSaturated(max_in_flight=1), obtido: {saturated:?}"
    );

    // Libera a barreira a partir do worker Tokio (impossível se o I/O bloqueante estivesse inline).
    barrier_anchor.release();
    let receipt = append_task
        .await
        .expect("join append_task")
        .expect("append deve completar após liberação da barreira");
    assert_eq!(receipt.leaf_index, 0);
    assert_eq!(receipt.mmr_len, 1);
    svc_barrier
        .health_check_async()
        .await
        .expect("health_check_async deve responder com sucesso");

    // 2. Paridade criptográfica da prévia incremental O(log N) e escalabilidade sublinear.
    const SMALL_N: usize = 16;
    const LARGE_N: usize = 6_000;

    let small_db = tmp.path().join("scale-small.sqlite");
    let large_db = tmp.path().join("scale-large.sqlite");
    let (mut small_ref_mmr, _) = seed_evidential_wal(&small_db, SMALL_N);
    let (mut large_ref_mmr, _) = seed_evidential_wal(&large_db, LARGE_N);

    let small_anchor = Arc::new(TimingAnchorStore::new());
    let large_anchor = Arc::new(TimingAnchorStore::new());

    let small_svc = EvidentialService::open(
        &small_db,
        EvidentialSigningKey::generate().expect("keygen small"),
        Arc::clone(&small_anchor) as Arc<dyn AnchorPersistence>,
    )
    .await
    .expect("abrir small_svc");
    let large_svc = EvidentialService::open(
        &large_db,
        EvidentialSigningKey::generate().expect("keygen large"),
        Arc::clone(&large_anchor) as Arc<dyn AnchorPersistence>,
    )
    .await
    .expect("abrir large_svc");

    // Verifica paridade exata de `preview_next_root`, `preview_next_mmr_root` e `append`
    // cruzando fronteiras de potência de 2 (16..34).
    let mut small_envelopes = Vec::with_capacity(18);
    for i in 0..18 {
        let tag = format!("small-append-{i}");
        small_envelopes.push(WormGraph::build_canonical_envelope(
            "SublinearParityCheck",
            Digest32::blake3(b"EV:PARITY:SUBJ", tag.as_bytes()),
            Digest32::blake3(b"EV:PARITY:PAY", tag.as_bytes()),
            None,
            vec![],
        ));
    }
    for (i, env) in small_envelopes.into_iter().enumerate() {
        let preview = small_svc.preview_next_root(env.record_hash).await;
        small_ref_mmr.append(env.record_hash.0);
        let expected_root = Digest32(small_ref_mmr.root());
        assert_eq!(
            preview, expected_root,
            "preview_next_root divergiu do MMR de referência na iteração {i}"
        );
        small_anchor.mark_append_start();
        let rec = small_svc
            .append(env, Some(sample_workload_identity("scale-small")))
            .await
            .expect("append small");
        assert_eq!(rec.mmr_root, expected_root);
    }
    let small_pre_anchor_elapsed = small_anchor.take_pre_anchor_total();

    // Mede 64 prévias incrementais em N=6_000 (O(log N) conclui em poucos milissegundos).
    let preview_probe_start = Instant::now();
    for i in 0..64u64 {
        let probe_leaf = Digest32::blake3(b"EV:PREVIEW:PROBE", &i.to_le_bytes());
        let _ = large_svc.preview_next_root(probe_leaf).await;
    }
    let large_preview_elapsed = preview_probe_start.elapsed();
    assert!(
        large_preview_elapsed < Duration::from_millis(100),
        "64 chamadas a preview_next_root em N={LARGE_N} devem ser O(log N) (<100ms), obtido: {large_preview_elapsed:?}"
    );

    // Mede 18 appends em N=6_000 e valida paridade exata + escalabilidade sublinear frente a N=16.
    let mut large_envelopes = Vec::with_capacity(18);
    for i in 0..18 {
        let tag = format!("large-append-{i}");
        large_envelopes.push(WormGraph::build_canonical_envelope(
            "SublinearScaleAppend",
            Digest32::blake3(b"EV:LARGE:SUBJ", tag.as_bytes()),
            Digest32::blake3(b"EV:LARGE:PAY", tag.as_bytes()),
            None,
            vec![],
        ));
    }
    for (i, env) in large_envelopes.into_iter().enumerate() {
        let preview = large_svc.preview_next_root(env.record_hash).await;
        large_ref_mmr.append(env.record_hash.0);
        let expected_root = Digest32(large_ref_mmr.root());
        assert_eq!(
            preview, expected_root,
            "preview_next_root em N={LARGE_N} divergiu do MMR de referência na iteração {i}"
        );
        large_anchor.mark_append_start();
        let rec = large_svc
            .append(env, Some(sample_workload_identity("scale-large")))
            .await
            .expect("append large");
        assert_eq!(rec.mmr_root, expected_root);
    }
    let large_pre_anchor_elapsed = large_anchor.take_pre_anchor_total();

    // Isola a fase pré-âncora (sem ruído de fsync do COMMIT SQLite): com crescimento de 375x
    // (16 -> 6_000), O(log N) permanece em poucos milissegundos (~1x), enquanto reconstrução O(N)
    // explode linearmente em centenas de milissegundos.
    let max_allowed = small_pre_anchor_elapsed.saturating_mul(5) + Duration::from_millis(40);
    assert!(
        large_pre_anchor_elapsed <= max_allowed,
        "EvidentialService::append não escalou sublinearmente na prévia MMR entre N={SMALL_N} ({small_pre_anchor_elapsed:?}) e N={LARGE_N} ({large_pre_anchor_elapsed:?}); limite={max_allowed:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn evidential_io_envelope_and_synthetic_huge_mmr_preview() {
    use std::sync::Arc;
    use std::time::Instant;

    use arkhe_attestation_daemon::{
        preview_incremental_mmr_root, AnchorPersistence, EvidentialIoEnvelope, EvidentialService,
    };
    use arkhe_mmr::Mmr;

    struct FastMemoryAnchor;

    impl AnchorPersistence for FastMemoryAnchor {
        fn persist_anchor(
            &self,
            _record_hash: Digest32,
            mmr_root: Digest32,
            leaf_index: usize,
        ) -> Result<String, String> {
            Ok(format!("mem-anchor:{leaf_index}:{}", mmr_root.to_hex()))
        }
    }

    assert!(matches!(
        EvidentialIoEnvelope::new(0, Duration::from_millis(500)),
        Err(EvidentialError::InvalidIoEnvelope(_))
    ));
    assert!(matches!(
        EvidentialIoEnvelope::new(1, Duration::ZERO),
        Err(EvidentialError::InvalidIoEnvelope(_))
    ));

    let tmp = TempDir::new().expect("tempdir");
    let envelope_cfg = EvidentialIoEnvelope::new(4, Duration::from_secs(2)).expect("envelope");
    let service = EvidentialService::open_with_io_envelope(
        &tmp.path().join("io-env.sqlite"),
        EvidentialSigningKey::generate().expect("keygen"),
        Arc::new(FastMemoryAnchor),
        envelope_cfg,
    )
    .await
    .expect("abrir EvidentialService com EvidentialIoEnvelope");
    assert_eq!(service.io_envelope(), envelope_cfg);
    service
        .health_check_async()
        .await
        .expect("health_check_async deve responder com sucesso");

    let mut ref_mmr = Mmr::new();
    let wi = sample_workload_identity("io-envelope-preview");
    for idx in 0..16usize {
        let env = WormGraph::build_canonical_envelope(
            "SublinearMmrPreviewTest",
            Digest32::blake3(b"EV:IOENV:SUBJ", &(idx as u64).to_le_bytes()),
            Digest32::blake3(b"EV:IOENV:PAY", &(idx as u64).to_le_bytes()),
            None,
            vec![],
        );
        let preview = service
            .preview_next_mmr_root(env.record_hash)
            .await
            .expect("preview_next_mmr_root");
        ref_mmr.append(env.record_hash.0);
        let expected_root = Digest32(ref_mmr.root());
        assert_eq!(preview.leaf_index, idx);
        assert_eq!(preview.mmr_len, idx + 1);
        assert_eq!(preview.mmr_root, expected_root);
        let rec = service
            .append(env, Some(wi.clone()))
            .await
            .expect("append com EvidentialIoEnvelope");
        assert_eq!(rec.mmr_root, expected_root);
    }

    let huge_leaf_count: u64 = (1u64 << 30) - 1;
    let peak_count = huge_leaf_count.count_ones() as usize;
    assert_eq!(peak_count, 30);
    let synthetic_peaks: Vec<Digest32> = (0..peak_count)
        .map(|i| Digest32::blake3(b"EV:PEAK", &(i as u64).to_le_bytes()))
        .collect();
    let next_hash = Digest32::blake3(b"EV:NEXT", b"leaf-2p30");
    let start = Instant::now();
    let huge_preview = preview_incremental_mmr_root(huge_leaf_count, &synthetic_peaks, next_hash)
        .expect("prévia incremental para 2^30 - 1 folhas");
    let elapsed = start.elapsed();
    let expected_snapshot =
        arkhe_wormgraph::regenerate::advance_peaks(huge_leaf_count, &synthetic_peaks, next_hash)
            .expect("advance_peaks de referência");
    assert_eq!(huge_preview.leaf_index, huge_leaf_count as usize);
    assert_eq!(huge_preview.mmr_len, (huge_leaf_count + 1) as usize);
    assert_eq!(huge_preview.mmr_root, expected_snapshot.root);
    assert!(
        elapsed < Duration::from_millis(50),
        "prévia incremental O(log N) para 2^30 folhas demorou demais: {elapsed:?}"
    );
}

#[tokio::test]
async fn rejects_oversized_evidential_payload_without_newline_and_times_out_silent_client_out_of_process(
) {
    use arkhe_attestation_daemon::EvidentialIpcResponse;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};

    let tmp = TempDir::new().expect("tempdir");
    let my_uid = current_uid(tmp.path());
    let my_pid = current_pid();

    let att_sock = tmp.path().join("att-bounded.sock");
    let att_db = tmp.path().join("att-bounded.sqlite");
    let att_key = tmp.path().join("att-bounded.key");
    let ev_sock = tmp.path().join("ev-bounded.sock");
    let ev_db = tmp.path().join("ev-bounded.sqlite");
    let ev_key = tmp.path().join("ev-bounded.mldsa65");
    let ev_anchor = tmp.path().join("ev-bounded.anchor");

    let daemon = EvidentialDaemonGuard::spawn(
        &att_sock,
        &att_db,
        &att_key,
        &ev_sock,
        &ev_db,
        &ev_key,
        &ev_anchor,
        &[my_uid],
        Some(&[my_pid]),
    );
    wait_for_socket(&ev_sock).await;

    // 1. Payload acima de MAX_EVIDENTIAL_IPC_LINE_BYTES sem '\n' mantendo o socket aberto ->
    //    rejeitado imediatamente em modo fail-closed antes de DEFAULT_IPC_READ_TIMEOUT.
    {
        let stream = UnixStream::connect(&ev_sock)
            .await
            .expect("conectar ao socket evidencial");
        let (read_half, mut write_half) = stream.into_split();
        let writer = tokio::spawn(async move {
            let oversized = vec![b'B'; MAX_EVIDENTIAL_IPC_LINE_BYTES + 4096];
            let _ = write_half.write_all(&oversized).await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let started = std::time::Instant::now();
        let mut reader = BufReader::new(read_half);
        let mut response_line = String::new();
        let n = tokio::time::timeout(
            DEFAULT_IPC_READ_TIMEOUT,
            reader.read_line(&mut response_line),
        )
        .await
        .expect("daemon evidencial deve rejeitar payload oversized sem '\\n' antes do timeout")
        .expect("ler resposta fail-closed evidencial");
        let elapsed = started.elapsed();
        writer.abort();

        assert!(
            n > 0,
            "daemon evidencial deve retornar erro JSON fail-closed"
        );
        assert!(
            elapsed < DEFAULT_IPC_READ_TIMEOUT,
            "rejeição de payload oversized evidencial deve ocorrer antes do timeout (elapsed={elapsed:?})"
        );
        let resp: EvidentialIpcResponse = serde_json::from_str(response_line.trim())
            .expect("desserializar EvidentialIpcResponse");
        assert!(!resp.ok);
        assert!(resp.receipt.is_none());
        let err = resp.error.unwrap_or_default();
        assert!(
            err.contains("FAIL_CLOSED") && err.contains("excede limite máximo"),
            "erro deve indicar payload acima do limite em modo fail-closed, obtido: {err}"
        );
    }

    // 2. Cliente silencioso (slowloris) que abre o socket evidencial sem enviar '\n' ->
    //    expira em DEFAULT_IPC_READ_TIMEOUT com resposta fail-closed e fecha conexão.
    {
        let stream = UnixStream::connect(&ev_sock)
            .await
            .expect("conectar cliente silencioso ao socket evidencial");
        let (read_half, _write_half) = stream.into_split();

        let started = std::time::Instant::now();
        let mut reader = BufReader::new(read_half);
        let mut response_line = String::new();
        let n = tokio::time::timeout(
            DEFAULT_IPC_READ_TIMEOUT + Duration::from_secs(3),
            reader.read_line(&mut response_line),
        )
        .await
        .expect("daemon evidencial não aplicou DEFAULT_IPC_READ_TIMEOUT para peer silencioso")
        .expect("ler resposta de timeout evidencial");
        let elapsed = started.elapsed();

        assert!(
            n > 0,
            "daemon evidencial deve enviar resposta JSON fail-closed ao expirar timeout"
        );
        assert!(
            elapsed >= DEFAULT_IPC_READ_TIMEOUT.saturating_sub(Duration::from_millis(150)),
            "timeout evidencial não deve disparar prematuramente (elapsed={elapsed:?})"
        );
        let resp: EvidentialIpcResponse = serde_json::from_str(response_line.trim())
            .expect("desserializar EvidentialIpcResponse");
        assert!(!resp.ok);
        assert!(resp.receipt.is_none());
        let err = resp.error.unwrap_or_default();
        assert!(
            err.contains("FAIL_CLOSED") && err.contains("timeout"),
            "erro deve indicar timeout de leitura fail-closed, obtido: {err}"
        );

        let mut trailing = String::new();
        let eof = reader
            .read_line(&mut trailing)
            .await
            .expect("verificar EOF");
        assert_eq!(eof, 0, "conexão evidencial deve ser encerrada após timeout");
    }

    // 3. Controle positivo: daemon evidencial permanece responsivo após ambos os ataques.
    let ok_resp = send_evidential_ipc_command_pinned(&ev_sock, &EvidentialIpcCommand::Health, &[])
        .await
        .expect("Health evidencial deve responder após vetores de ataque");
    assert!(ok_resp.ok);

    // 4. Lado cliente (`send_evidential_ipc_command_pinned`): rejeita resposta oversized sem '\n'
    //    antes de DEFAULT_IPC_READ_TIMEOUT.
    {
        let mock_sock = tmp.path().join("malicious_ev_server.sock");
        let listener = UnixListener::bind(&mock_sock).expect("bind mock evidential socket");
        let mock_server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept mock");
            let (read_half, mut write_half) = stream.into_split();
            let mut req_reader = BufReader::new(read_half);
            let mut req_line = String::new();
            let _ = req_reader.read_line(&mut req_line).await;
            let oversized = vec![b'Y'; MAX_EVIDENTIAL_IPC_LINE_BYTES + 4096];
            let _ = write_half.write_all(&oversized).await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let started = std::time::Instant::now();
        let err =
            send_evidential_ipc_command_pinned(&mock_sock, &EvidentialIpcCommand::Health, &[])
                .await
                .expect_err(
                    "send_evidential_ipc_command_pinned deve rejeitar resposta oversized sem '\\n'",
                );
        let elapsed = started.elapsed();
        mock_server.abort();

        let err_msg = err.to_string();
        assert!(
            err_msg.contains("excede limite máximo"),
            "erro do cliente evidencial deve indicar excesso de limite, obtido: {err_msg}"
        );
        assert!(
            elapsed < DEFAULT_IPC_READ_TIMEOUT,
            "rejeição no cliente evidencial deve ocorrer antes de DEFAULT_IPC_READ_TIMEOUT (elapsed={elapsed:?})"
        );
    }

    daemon.stop();
}

#[test]
fn f01_rejects_unknown_fields_in_evidential_receipt_response_and_key_file() {
    use arkhe_attestation_daemon::EvidentialIpcResponse;
    use serde_json::json;

    let tmp = TempDir::new().expect("tempdir");
    let key_path = tmp.path().join("evidential.mldsa65");
    let signing_key =
        EvidentialSigningKey::load_or_create(&key_path).expect("criar arquivo de chave ML-DSA-65");

    // 1. SignedEvidentialReceipt: controle positivo e rejeição fail-closed de campo desconhecido.
    let receipt = SignedEvidentialReceipt {
        record_hash: Digest32::blake3(b"EV:F01:REC", b"rec-1"),
        mmr_root: Digest32::blake3(b"EV:F01:MMR", b"mmr-1"),
        mmr_len: 1,
        leaf_index: 0,
        anchor_ref: "file:///tmp/ev.anchor#0".into(),
        workload_identity: sample_workload_identity("f01"),
        public_key_hex: hex::encode(signing_key.public_key_bytes()),
        signature_hex: "00".repeat(EVIDENTIAL_MLDSA65_SIG_LEN),
    };
    let receipt_val = serde_json::to_value(&receipt).expect("serializar SignedEvidentialReceipt");
    let _: SignedEvidentialReceipt = serde_json::from_value(receipt_val.clone())
        .expect("SignedEvidentialReceipt válido deve desserializar");

    let mut bad_receipt = receipt_val;
    bad_receipt
        .as_object_mut()
        .unwrap()
        .insert("injected_f01".into(), json!("bad"));
    let err = serde_json::from_value::<SignedEvidentialReceipt>(bad_receipt)
        .expect_err("F0.1 fail-closed: SignedEvidentialReceipt deve rejeitar campo desconhecido");
    assert!(
        err.to_string().contains("unknown field"),
        "erro em SignedEvidentialReceipt deve citar 'unknown field', obtido: {err}"
    );

    // 2. EvidentialIpcResponse: controle positivo e rejeição fail-closed de campo desconhecido.
    let response = EvidentialIpcResponse {
        ok: true,
        mldsa65_public_key_hex: Some(hex::encode(signing_key.public_key_bytes())),
        receipt: Some(receipt),
        envelope: None,
        mmr_root: Some(Digest32::blake3(b"EV:F01:MMR", b"mmr-1")),
        mmr_len: Some(1),
        error: None,
    };
    let response_val = serde_json::to_value(&response).expect("serializar EvidentialIpcResponse");
    let _: EvidentialIpcResponse = serde_json::from_value(response_val.clone())
        .expect("EvidentialIpcResponse válida deve desserializar");

    let mut bad_response = response_val;
    bad_response
        .as_object_mut()
        .unwrap()
        .insert("injected_f01".into(), json!(true));
    let err = serde_json::from_value::<EvidentialIpcResponse>(bad_response)
        .expect_err("F0.1 fail-closed: EvidentialIpcResponse deve rejeitar campo desconhecido");
    assert!(
        err.to_string().contains("unknown field"),
        "erro em EvidentialIpcResponse deve citar 'unknown field', obtido: {err}"
    );

    // 3. PersistedMlDsa65KeyFile: arquivo de chave adulterado com campo desconhecido falha fechado
    //    em EvidentialSigningKey::load_or_create.
    let raw_key = std::fs::read_to_string(&key_path).expect("ler arquivo de chave ML-DSA-65");
    let mut key_json: serde_json::Value =
        serde_json::from_str(raw_key.trim()).expect("JSON válido no arquivo de chave");
    key_json
        .as_object_mut()
        .unwrap()
        .insert("injected_f01".into(), json!("bad"));
    std::fs::write(
        &key_path,
        serde_json::to_string(&key_json).expect("serializar chave adulterada"),
    )
    .expect("gravar arquivo de chave adulterado");

    let load_err = EvidentialSigningKey::load_or_create(&key_path)
        .err()
        .expect("F0.1 fail-closed: PersistedMlDsa65KeyFile deve rejeitar campo desconhecido");
    let load_msg = load_err.to_string();
    assert!(
        matches!(load_err, EvidentialError::InvalidKeyMaterial(_))
            && load_msg.contains("unknown field"),
        "erro em PersistedMlDsa65KeyFile deve ser InvalidKeyMaterial com 'unknown field', obtido: {load_msg}"
    );
}

#[tokio::test]
async fn key_creation_enforces_atomic_0600_and_load_rejects_world_readable_or_oversized_key() {
    use arkhe_attestation_daemon::{MAX_ED25519_KEY_FILE_BYTES, MAX_MLDSA65_KEY_FILE_BYTES};
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");

    // 1. ML-DSA-65: criação atômica 0o600 sem resíduos temporários e recarga consistente.
    let mldsa_dir = tmp.path().join("mldsa");
    let mldsa_key_path = mldsa_dir.join("evidential.mldsa65");
    let created = EvidentialSigningKey::load_or_create(&mldsa_key_path)
        .expect("criação inicial da chave ML-DSA-65 deve passar");
    let mldsa_mode = std::fs::symlink_metadata(&mldsa_key_path)
        .expect("metadata da chave ML-DSA-65")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mldsa_mode, 0o600,
        "chave ML-DSA-65 deve ser criada com permissão 0o600"
    );
    let entries: Vec<String> = std::fs::read_dir(&mldsa_dir)
        .expect("listar diretório ML-DSA-65")
        .map(|e| {
            e.expect("entrada")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(
        entries,
        vec!["evidential.mldsa65".to_string()],
        "criação atômica não pode deixar arquivos temporários residuais"
    );
    let reloaded = EvidentialSigningKey::load_or_create(&mldsa_key_path)
        .expect("recarga de chave ML-DSA-65 0o600 válida deve passar");
    assert_eq!(created.public_key_bytes(), reloaded.public_key_bytes());

    // 2. ML-DSA-65: arquivo world-readable (0o644) e group-readable (0o640) devem falhar fechado.
    std::fs::set_permissions(&mldsa_key_path, std::fs::Permissions::from_mode(0o644))
        .expect("aplicar 0o644 para teste negativo");
    let world_err = EvidentialSigningKey::load_or_create(&mldsa_key_path)
        .err()
        .expect("chave ML-DSA-65 world-readable (0o644) deve ser rejeitada fail-closed");
    assert!(
        matches!(world_err, EvidentialError::InvalidKeyMaterial(_)),
        "esperado InvalidKeyMaterial para 0o644, obtido: {world_err}"
    );

    std::fs::set_permissions(&mldsa_key_path, std::fs::Permissions::from_mode(0o640))
        .expect("aplicar 0o640 para teste negativo");
    assert!(
        EvidentialSigningKey::load_or_create(&mldsa_key_path).is_err(),
        "chave ML-DSA-65 group-readable (0o640) deve ser rejeitada fail-closed"
    );
    std::fs::set_permissions(&mldsa_key_path, std::fs::Permissions::from_mode(0o600))
        .expect("restaurar 0o600");

    // 3. ML-DSA-65: symlink para chave 0o600 válida (e symlink quebrado) devem falhar fechado.
    let mldsa_symlink = mldsa_dir.join("evidential-link.mldsa65");
    symlink(&mldsa_key_path, &mldsa_symlink).expect("criar symlink ML-DSA-65");
    assert!(
        EvidentialSigningKey::load_or_create(&mldsa_symlink).is_err(),
        "symlink de chave ML-DSA-65 deve ser rejeitado fail-closed"
    );
    let mldsa_dangling = mldsa_dir.join("evidential-dangling.mldsa65");
    symlink(mldsa_dir.join("nao-existe.mldsa65"), &mldsa_dangling)
        .expect("criar symlink quebrado ML-DSA-65");
    assert!(
        EvidentialSigningKey::load_or_create(&mldsa_dangling).is_err(),
        "symlink quebrado de chave ML-DSA-65 deve ser rejeitado fail-closed"
    );

    // 4. ML-DSA-65: arquivo válido porém acima de MAX_MLDSA65_KEY_FILE_BYTES (com padding de espaços)
    //    deve ser rejeitado fail-closed antes de desserializar.
    let raw_mldsa = std::fs::read_to_string(&mldsa_key_path).expect("ler chave ML-DSA-65");
    let oversized_mldsa_path = mldsa_dir.join("evidential-oversized.mldsa65");
    let mut oversized_mldsa = raw_mldsa;
    let pad_len = MAX_MLDSA65_KEY_FILE_BYTES
        .saturating_sub(oversized_mldsa.len())
        .saturating_add(64);
    oversized_mldsa.push_str(&" ".repeat(pad_len));
    std::fs::write(&oversized_mldsa_path, &oversized_mldsa).expect("gravar ML-DSA-65 oversized");
    std::fs::set_permissions(
        &oversized_mldsa_path,
        std::fs::Permissions::from_mode(0o600),
    )
    .expect("aplicar 0o600 no arquivo oversized");
    assert!(
        EvidentialSigningKey::load_or_create(&oversized_mldsa_path).is_err(),
        "arquivo ML-DSA-65 acima de MAX_MLDSA65_KEY_FILE_BYTES deve ser rejeitado fail-closed"
    );

    // 5. Ed25519 (binário real arkhe-attestation-daemon): criação atômica 0o600 sem resíduos.
    let my_uid = current_uid(tmp.path());
    let my_pid = current_pid();
    let ed_dir = tmp.path().join("ed25519");
    std::fs::create_dir_all(&ed_dir).expect("criar dir ed25519");
    let att_sock = ed_dir.join("att.sock");
    let att_db = ed_dir.join("att.sqlite");
    let att_key = ed_dir.join("att.key");
    let ev_sock = ed_dir.join("ev.sock");
    let ev_db = ed_dir.join("ev.sqlite");
    let ev_key = ed_dir.join("ev.mldsa65");
    let ev_anchor = ed_dir.join("ev.anchor");

    let daemon = EvidentialDaemonGuard::spawn(
        &att_sock,
        &att_db,
        &att_key,
        &ev_sock,
        &ev_db,
        &ev_key,
        &ev_anchor,
        &[my_uid],
        Some(&[my_pid]),
    );
    wait_for_socket(&ev_sock).await;

    let ed_mode = std::fs::symlink_metadata(&att_key)
        .expect("metadata da chave Ed25519")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        ed_mode, 0o600,
        "chave Ed25519 deve ser criada com permissão 0o600"
    );
    let ev_mode = std::fs::symlink_metadata(&ev_key)
        .expect("metadata da chave ML-DSA-65 do daemon")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        ev_mode, 0o600,
        "chave ML-DSA-65 do daemon deve ser criada com permissão 0o600"
    );
    let leftover_tmp: Vec<String> = std::fs::read_dir(&ed_dir)
        .expect("listar diretório do daemon")
        .map(|e| {
            e.expect("entrada")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.contains(".tmp."))
        .collect();
    assert!(
        leftover_tmp.is_empty(),
        "não pode haver arquivos temporários residuais após criação das chaves: {leftover_tmp:?}"
    );
    daemon.stop();

    let bin = env!("CARGO_BIN_EXE_arkhe-attestation-daemon");

    // 6. Ed25519: permissão world-readable (0o644) faz o daemon encerrar fail-closed.
    std::fs::set_permissions(&att_key, std::fs::Permissions::from_mode(0o644))
        .expect("aplicar 0o644 na chave Ed25519");
    let world_out = Command::new(bin)
        .args([
            "--socket",
            ed_dir.join("att-world.sock").to_str().expect("utf8"),
            "--db-path",
            ed_dir.join("att-world.sqlite").to_str().expect("utf8"),
            "--key-path",
            att_key.to_str().expect("utf8"),
        ])
        .output()
        .expect("executar daemon com chave Ed25519 0o644");
    assert!(
        !world_out.status.success(),
        "daemon deve rejeitar chave Ed25519 world-readable (0o644) em modo fail-closed"
    );
    std::fs::set_permissions(&att_key, std::fs::Permissions::from_mode(0o600))
        .expect("restaurar 0o600 na chave Ed25519");

    // 7. Ed25519: symlink faz o daemon encerrar fail-closed.
    let att_symlink = ed_dir.join("att-link.key");
    symlink(&att_key, &att_symlink).expect("criar symlink Ed25519");
    let symlink_out = Command::new(bin)
        .args([
            "--socket",
            ed_dir.join("att-sym.sock").to_str().expect("utf8"),
            "--db-path",
            ed_dir.join("att-sym.sqlite").to_str().expect("utf8"),
            "--key-path",
            att_symlink.to_str().expect("utf8"),
        ])
        .output()
        .expect("executar daemon com symlink Ed25519");
    assert!(
        !symlink_out.status.success(),
        "daemon deve rejeitar chave Ed25519 via symlink em modo fail-closed"
    );

    // 8. Ed25519: arquivo acima de MAX_ED25519_KEY_FILE_BYTES (hex válido + padding de espaços)
    //    faz o daemon encerrar fail-closed.
    let raw_ed = std::fs::read_to_string(&att_key).expect("ler chave Ed25519");
    let oversized_ed_path = ed_dir.join("att-oversized.key");
    let mut oversized_ed = raw_ed;
    oversized_ed.push_str(&" ".repeat(MAX_ED25519_KEY_FILE_BYTES + 32));
    std::fs::write(&oversized_ed_path, &oversized_ed).expect("gravar chave Ed25519 oversized");
    std::fs::set_permissions(&oversized_ed_path, std::fs::Permissions::from_mode(0o600))
        .expect("aplicar 0o600 na chave Ed25519 oversized");
    let oversized_out = Command::new(bin)
        .args([
            "--socket",
            ed_dir.join("att-over.sock").to_str().expect("utf8"),
            "--db-path",
            ed_dir.join("att-over.sqlite").to_str().expect("utf8"),
            "--key-path",
            oversized_ed_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("executar daemon com chave Ed25519 oversized");
    assert!(
        !oversized_out.status.success(),
        "daemon deve rejeitar chave Ed25519 acima de MAX_ED25519_KEY_FILE_BYTES em modo fail-closed"
    );
}

#[tokio::test]
async fn evidential_and_constitutional_uds_enforce_concurrency_limit_and_write_timeout() {
    use arkhe_attestation_daemon::{
        default_evidential_ipc_server_limits, default_ipc_peer_policy, default_ipc_server_limits,
        send_ipc_command, serve_evidential_unix_socket_with_shutdown,
        serve_unix_socket_with_persistence_policy_and_shutdown, write_bounded_ipc_line,
        AttestationIpcCommand, AttestationLedger, EvidentialService, FileAnchorStore,
        IsolatedAttestationService, LedgerMmrPersistence, PeerAuthPolicy, PersistedFormalState,
        RequestPolicyBindingProvider, UdsServerLimits, DEFAULT_IPC_WRITE_TIMEOUT,
        DEFAULT_WINDOW_SECS, MAX_IPC_LINE_BYTES,
    };
    use arkhe_kernel::AttestedAgiState;
    use ed25519_dalek::SigningKey;
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;
    use tokio::sync::oneshot;

    assert_eq!(
        DEFAULT_IPC_WRITE_TIMEOUT,
        Duration::from_secs(2),
        "DEFAULT_IPC_WRITE_TIMEOUT deve ser padronizado em 2s"
    );

    let tmp = TempDir::new().expect("tempdir");
    let my_uid = current_uid(tmp.path());

    // Construir serviços reais (constitucional e evidencial) isolados.
    let att_db = tmp.path().join("att_limits.sqlite");
    let ledger = AttestationLedger::open(&att_db).expect("abrir ledger");
    ledger
        .seed_genesis_if_empty(
            "default",
            PersistedFormalState {
                state: AttestedAgiState {
                    safety_e6: 920_000,
                    utility_e6: 860_000,
                    capability_e6: 500_000,
                },
                violations: 0,
                committed_at: 1_000,
            },
        )
        .expect("semear gênese");
    let att_service = Arc::new(IsolatedAttestationService::new(
        SigningKey::from_bytes(&[0x55u8; 32]),
        ledger,
        DEFAULT_WINDOW_SECS,
    ));

    let ev_db = tmp.path().join("ev_limits.sqlite");
    let ev_key_path = tmp.path().join("ev_limits.mldsa65");
    let ev_anchor_path = tmp.path().join("ev_limits.anchor");
    let mldsa_key = EvidentialSigningKey::load_or_create(&ev_key_path).expect("chave ML-DSA-65");
    let anchor_store = Arc::new(FileAnchorStore::new(ev_anchor_path));
    let ev_service = Arc::new(
        EvidentialService::open(&ev_db, mldsa_key, anchor_store)
            .await
            .expect("abrir EvidentialService"),
    );

    // 1. Limite inválido (max_concurrent_clients == 0) deve falhar fechado em ambos os servidores.
    let zero_att_limits = UdsServerLimits {
        max_concurrent_clients: 0,
        ..default_ipc_server_limits()
    };
    let zero_att_res = tokio::time::timeout(
        Duration::from_secs(2),
        serve_unix_socket_with_persistence_policy_and_shutdown(
            &tmp.path().join("att_zero.sock"),
            Arc::clone(&att_service),
            Arc::new(LedgerMmrPersistence::new(Arc::clone(&att_service))),
            Arc::new(RequestPolicyBindingProvider),
            default_ipc_peer_policy(),
            zero_att_limits,
            std::future::pending(),
            Duration::from_secs(1),
        ),
    )
    .await
    .expect("servidor constitucional com max_concurrent_clients=0 deve falhar imediatamente");
    assert!(
        zero_att_res.is_err(),
        "servidor constitucional deve rejeitar max_concurrent_clients=0 fail-closed"
    );

    let zero_ev_limits = UdsServerLimits {
        max_concurrent_clients: 0,
        ..default_evidential_ipc_server_limits()
    };
    let zero_ev_res = tokio::time::timeout(
        Duration::from_secs(2),
        serve_evidential_unix_socket_with_shutdown(
            &tmp.path().join("ev_zero.sock"),
            Arc::clone(&ev_service),
            PeerAuthPolicy::new(vec![my_uid], None),
            zero_ev_limits,
            std::future::pending(),
            Duration::from_secs(1),
        ),
    )
    .await
    .expect("servidor evidencial com max_concurrent_clients=0 deve falhar imediatamente");
    assert!(
        zero_ev_res.is_err(),
        "servidor evidencial deve rejeitar max_concurrent_clients=0 fail-closed"
    );

    // 2. Semáforo pré-spawn com max_concurrent_clients=2 no socket constitucional.
    {
        let att_sock = tmp.path().join("att_conc.sock");
        let limits = UdsServerLimits {
            max_concurrent_clients: 2,
            idle_read_timeout: Duration::from_millis(300),
            max_line_bytes: MAX_IPC_LINE_BYTES,
        };
        let (tx, rx) = oneshot::channel::<()>();
        let sock_srv = att_sock.clone();
        let svc_srv = Arc::clone(&att_service);
        let server = tokio::spawn(async move {
            serve_unix_socket_with_persistence_policy_and_shutdown(
                &sock_srv,
                Arc::clone(&svc_srv),
                Arc::new(LedgerMmrPersistence::new(Arc::clone(&svc_srv))),
                Arc::new(RequestPolicyBindingProvider),
                default_ipc_peer_policy(),
                limits,
                async move {
                    let _ = rx.await;
                },
                Duration::from_secs(2),
            )
            .await
        });
        wait_for_socket(&att_sock).await;

        let mut stalled = Vec::new();
        for _ in 0..2 {
            let mut peer = UnixStream::connect(&att_sock)
                .await
                .expect("conectar peer constitucional");
            peer.write_all(br#"{"cmd":"health""#)
                .await
                .expect("enviar prefixo parcial");
            peer.flush().await.expect("flush prefixo");
            stalled.push(peer);
        }
        tokio::time::sleep(Duration::from_millis(60)).await;

        let mut excess = UnixStream::connect(&att_sock)
            .await
            .expect("abrir 3ª conexão constitucional");
        let _ = excess.write_all(b"{\"cmd\":\"health\"}\n").await;
        let mut excess_buf = Vec::new();
        let excess_read = tokio::time::timeout(
            Duration::from_millis(200),
            excess.read_to_end(&mut excess_buf),
        )
        .await;
        let rejected = match excess_read {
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
            rejected,
            "3ª conexão constitucional acima de max_concurrent_clients=2 deve falhar fechado; res={excess_read:?}"
        );
        drop(excess);

        // Após expiração do idle_read_timeout, permits são liberados e cliente legítimo passa.
        tokio::time::sleep(Duration::from_millis(450)).await;
        drop(stalled);
        let recovered = send_ipc_command(&att_sock, &AttestationIpcCommand::Health)
            .await
            .expect("socket constitucional deve recuperar após liberação de permits");
        assert!(recovered.ok);

        let _ = tx.send(());
        server
            .await
            .expect("join servidor constitucional")
            .expect("encerramento limpo constitucional");
    }

    // 3. Semáforo pré-spawn com max_concurrent_clients=2 + rejeição de chave duplicada no socket evidencial.
    {
        let ev_sock = tmp.path().join("ev_conc.sock");
        let limits = UdsServerLimits {
            max_concurrent_clients: 2,
            idle_read_timeout: Duration::from_millis(300),
            max_line_bytes: MAX_EVIDENTIAL_IPC_LINE_BYTES,
        };
        let (tx, rx) = oneshot::channel::<()>();
        let sock_srv = ev_sock.clone();
        let svc_srv = Arc::clone(&ev_service);
        let server = tokio::spawn(async move {
            serve_evidential_unix_socket_with_shutdown(
                &sock_srv,
                svc_srv,
                PeerAuthPolicy::new(vec![my_uid], None),
                limits,
                async move {
                    let _ = rx.await;
                },
                Duration::from_secs(2),
            )
            .await
        });
        wait_for_socket(&ev_sock).await;

        let mut stalled = Vec::new();
        for _ in 0..2 {
            let mut peer = UnixStream::connect(&ev_sock)
                .await
                .expect("conectar peer evidencial");
            peer.write_all(br#"{"cmd":"health""#)
                .await
                .expect("enviar prefixo parcial evidencial");
            peer.flush().await.expect("flush prefixo evidencial");
            stalled.push(peer);
        }
        tokio::time::sleep(Duration::from_millis(60)).await;

        let mut excess = UnixStream::connect(&ev_sock)
            .await
            .expect("abrir 3ª conexão evidencial");
        let _ = excess.write_all(b"{\"cmd\":\"health\"}\n").await;
        let mut excess_buf = Vec::new();
        let excess_read = tokio::time::timeout(
            Duration::from_millis(200),
            excess.read_to_end(&mut excess_buf),
        )
        .await;
        let rejected = match excess_read {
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
            rejected,
            "3ª conexão evidencial acima de max_concurrent_clients=2 deve falhar fechado; res={excess_read:?}"
        );
        drop(excess);

        tokio::time::sleep(Duration::from_millis(450)).await;
        drop(stalled);

        // Chave JSON duplicada no socket evidencial deve falhar fechado.
        let mut dup_stream = UnixStream::connect(&ev_sock)
            .await
            .expect("conectar para chave duplicada evidencial");
        dup_stream
            .write_all(b"{\"cmd\":\"health\",\"cmd\":\"get_public_key\"}\n")
            .await
            .expect("enviar comando evidencial duplicado");
        dup_stream.shutdown().await.expect("shutdown escrita");
        let mut dup_reader = BufReader::new(dup_stream);
        let mut dup_line = String::new();
        dup_reader
            .read_line(&mut dup_line)
            .await
            .expect("ler resposta evidencial duplicada");
        assert!(
            dup_line.contains("\"ok\":false") && dup_line.contains("duplicate JSON object key"),
            "socket evidencial deve rejeitar chave JSON duplicada, obtido: {dup_line}"
        );

        let recovered =
            send_evidential_ipc_command_pinned(&ev_sock, &EvidentialIpcCommand::Health, &[])
                .await
                .expect("socket evidencial deve recuperar após liberação de permits");
        assert!(recovered.ok);

        let _ = tx.send(());
        server
            .await
            .expect("join servidor evidencial")
            .expect("encerramento limpo evidencial");
    }

    // 4. Timeout de escrita fail-closed (`write_bounded_ipc_line`) contra peer que não drena leitura.
    let (mut writer, _stalled_reader) = tokio::io::duplex(64);
    let payload = vec![b'Z'; 512];
    let write_timeout = Duration::from_millis(120);
    let started = std::time::Instant::now();
    let write_res = tokio::time::timeout(
        Duration::from_secs(1),
        write_bounded_ipc_line(&mut writer, &payload, write_timeout),
    )
    .await
    .expect("write_bounded_ipc_line não deve travar indefinidamente contra peer lento");
    let elapsed = started.elapsed();
    let write_err = write_res.expect_err("escrita em peer travado deve retornar TimedOut");
    assert_eq!(
        write_err.kind(),
        std::io::ErrorKind::TimedOut,
        "erro de escrita deve ser TimedOut, obtido: {write_err}"
    );
    assert!(
        elapsed >= write_timeout.saturating_sub(Duration::from_millis(30)),
        "timeout de escrita não deve disparar prematuramente (elapsed={elapsed:?})"
    );
}
