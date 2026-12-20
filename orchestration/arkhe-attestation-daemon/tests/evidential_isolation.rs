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
    EvidentialSigningKey, SignedEvidentialReceipt, EVIDENTIAL_MLDSA65_PK_LEN,
    EVIDENTIAL_MLDSA65_SIG_LEN,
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
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    use arkhe_attestation_daemon::{
        preview_incremental_mmr_root, AnchorPersistence, EvidentialIoEnvelope, EvidentialService,
    };
    use arkhe_mmr::Mmr;

    struct SlowBlockingAnchor {
        sleep_duration: Duration,
        calls: Arc<AtomicUsize>,
    }

    impl AnchorPersistence for SlowBlockingAnchor {
        fn persist_anchor(
            &self,
            _record_hash: Digest32,
            mmr_root: Digest32,
            leaf_index: usize,
        ) -> Result<String, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(self.sleep_duration);
            Ok(format!("slow-anchor:{leaf_index}:{}", mmr_root.to_hex()))
        }
    }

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

    // 1. Validação fail-closed do EvidentialIoEnvelope.
    assert!(matches!(
        EvidentialIoEnvelope::new(0, Duration::from_millis(500)),
        Err(EvidentialError::InvalidIoEnvelope(_))
    ));
    assert!(matches!(
        EvidentialIoEnvelope::new(1, Duration::ZERO),
        Err(EvidentialError::InvalidIoEnvelope(_))
    ));

    // 2. Non-starvation no runtime Tokio de worker único (`current_thread`):
    //    `persist_anchor` bloqueia 90 ms em I/O síncrono, mas o worker Tokio permanece livre
    //    para agendar tarefas assíncronas concorrentes.
    let tmp = TempDir::new().expect("tempdir");
    let slow_db = tmp.path().join("slow-ev.sqlite");
    let slow_calls = Arc::new(AtomicUsize::new(0));
    let slow_anchor: Arc<dyn AnchorPersistence> = Arc::new(SlowBlockingAnchor {
        sleep_duration: Duration::from_millis(90),
        calls: Arc::clone(&slow_calls),
    });
    let envelope_cfg = EvidentialIoEnvelope::new(2, Duration::from_secs(2)).expect("envelope");
    let slow_key = EvidentialSigningKey::generate().expect("gerar chave ML-DSA-65");
    let slow_service =
        EvidentialService::open_with_envelope(&slow_db, slow_key, slow_anchor, envelope_cfg)
            .await
            .expect("abrir EvidentialService com âncora lenta");
    assert_eq!(slow_service.io_envelope(), envelope_cfg);

    let keep_ticking = Arc::new(AtomicBool::new(true));
    let ticks = Arc::new(AtomicUsize::new(0));
    let tick_flag = Arc::clone(&keep_ticking);
    let tick_counter = Arc::clone(&ticks);
    let heartbeat = tokio::spawn(async move {
        while tick_flag.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
            tick_counter.fetch_add(1, Ordering::SeqCst);
        }
    });

    let slow_env = WormGraph::build_canonical_envelope(
        "NonStarvationTest",
        Digest32::blake3(b"EV:SUBJ", b"non-starve-1"),
        Digest32::blake3(b"EV:PAY", b"non-starve-payload-1"),
        None,
        vec![],
    );
    let slow_receipt = slow_service
        .append(slow_env, Some(sample_workload_identity("non-starve-1")))
        .await
        .expect("append com âncora lenta deve concluir sem starvation");
    keep_ticking.store(false, Ordering::SeqCst);
    heartbeat.await.expect("encerrar tarefa heartbeat");

    assert_eq!(slow_calls.load(Ordering::SeqCst), 1);
    assert_eq!(slow_receipt.leaf_index, 0);
    let observed_ticks = ticks.load(Ordering::SeqCst);
    assert!(
        observed_ticks >= 3,
        "worker Tokio sofreu starvation durante append bloqueante: apenas {observed_ticks} ticks em 90 ms"
    );
    slow_service
        .health_check_async()
        .await
        .expect("health_check_async deve responder com sucesso");

    // 3. Paridade bit-a-bit da prévia incremental MMR com Mmr completo ao longo de 128 anexações.
    let scale_db = tmp.path().join("scale-ev.sqlite");
    let scale_key = EvidentialSigningKey::generate().expect("gerar chave ML-DSA-65");
    let scale_service = EvidentialService::open_with_envelope(
        &scale_db,
        scale_key,
        Arc::new(FastMemoryAnchor),
        EvidentialIoEnvelope::new(4, Duration::from_secs(2)).expect("envelope"),
    )
    .await
    .expect("abrir EvidentialService para teste de escala");

    let mut ref_mmr = Mmr::new();
    let mut prev_hash: Option<Digest32> = None;
    let wi = sample_workload_identity("sublinear-scale");
    for idx in 0..128usize {
        let parents = prev_hash.into_iter().collect();
        let env = WormGraph::build_canonical_envelope(
            "SublinearMmrScaleTest",
            Digest32::blake3(b"EV:SCALE:SUBJ", &(idx as u64).to_le_bytes()),
            Digest32::blake3(b"EV:SCALE:PAY", &(idx as u64).to_le_bytes()),
            None,
            parents,
        );
        let preview = scale_service
            .preview_next_mmr_root(env.record_hash)
            .await
            .expect("prévia incremental MMR");
        ref_mmr.append(env.record_hash.0);
        let expected_root = Digest32(ref_mmr.root());
        assert_eq!(preview.leaf_index, idx);
        assert_eq!(preview.mmr_len, idx + 1);
        assert_eq!(
            preview.mmr_root, expected_root,
            "divergência na prévia incremental MMR no índice {idx}"
        );

        let receipt = scale_service
            .append(env.clone(), Some(wi.clone()))
            .await
            .expect("append incremental");
        assert_eq!(receipt.leaf_index, idx);
        assert_eq!(receipt.mmr_len, idx + 1);
        assert_eq!(receipt.mmr_root, expected_root);
        prev_hash = Some(env.record_hash);
    }

    // 4. Escala sublinear O(log N): prévia incremental com N = 2^30 - 1 (30 picos) executa em microssegundos
    //    sem jamais alocar ou percorrer N folhas.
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
