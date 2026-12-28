//! Testes de consumidor/integração do contrato de durabilidade SQLite WAL
//! (`journal_mode = WAL`, `synchronous = FULL`, `foreign_keys = ON`) e recuperação
//! pós-queda abrupta sem `wal_checkpoint_truncate`, preservando integridade de estado
//! formal e bloqueio de replay (`INV-ARKHE-07`).

use std::fs;
use std::path::Path;

use arkhe_attestation_daemon::{
    AttestationLedger, LedgerError, PersistedFormalState, SqliteDurabilityPolicy,
    SqliteDurabilitySnapshot,
};
use arkhe_core::Digest32;
use arkhe_kernel::AttestedAgiState;
use rusqlite::{Connection, OpenFlags};

fn make_digest(domain: &[u8], tag: &[u8]) -> Digest32 {
    Digest32::blake3(domain, tag)
}

fn make_state(
    safety_e6: u64,
    utility_e6: u64,
    capability_e6: u64,
    violations: u64,
    committed_at: i64,
) -> PersistedFormalState {
    PersistedFormalState {
        state: AttestedAgiState {
            safety_e6,
            utility_e6,
            capability_e6,
        },
        violations,
        committed_at,
    }
}

fn assert_recovered_ledger_integrity(
    reopened_path: &Path,
    expected_latest: PersistedFormalState,
    committed_ops: &[Digest32],
    unseen_op: Digest32,
) {
    let recovered = AttestationLedger::open(reopened_path)
        .expect("reabertura do razão após queda abrupta deve cumprir política WAL/FULL");
    let snapshot = recovered
        .durability_snapshot()
        .expect("leitura do snapshot de durabilidade após reabertura");
    assert_eq!(
        snapshot.journal_mode, "wal",
        "banco em disco reaberto deve permanecer em journal_mode=wal"
    );
    assert_eq!(
        snapshot.synchronous, 2,
        "banco em disco reaberto deve manter synchronous=FULL (2)"
    );
    assert_eq!(
        snapshot.foreign_keys, 1,
        "banco em disco reaberto deve manter foreign_keys=ON (1)"
    );

    assert_eq!(
        recovered
            .latest_formal_state("default")
            .expect("consulta do último estado formal"),
        Some(expected_latest),
        "último estado formal gravado antes da queda abrupta deve ser recuperado integralmente"
    );

    for (idx, op_id) in committed_ops.iter().enumerate() {
        assert!(
            recovered
                .has_replayed(*op_id)
                .expect("consulta ao replay_journal"),
            "entrada #{idx} do replay_journal deve sobreviver à queda abrupta"
        );
        let replay_err = recovered
            .commit_attestation_atomically(
                "default",
                *op_id,
                make_digest(b"WAL:REPLAY-REQ", &[idx as u8]),
                make_digest(b"WAL:REPLAY-INTENT", &[idx as u8]),
                1_770_000_500,
                1_770_000_800,
                make_state(910_000, 880_000, 810_000, 0, 1_770_000_500),
            )
            .expect_err("reexecução de operation_id já persistido deve falhar fechado");
        assert!(
            matches!(replay_err, LedgerError::ReplayDetected(_)),
            "esperado LedgerError::ReplayDetected (INV-ARKHE-07), obtido: {replay_err:?}"
        );
    }

    assert!(
        !recovered
            .has_replayed(unseen_op)
            .expect("consulta para operation_id inédito"),
        "operation_id inédito não deve constar no replay_journal"
    );

    let post_recovery_state = make_state(965_000, 915_000, 835_000, 0, 1_770_000_900);
    recovered
        .commit_attestation_atomically(
            "default",
            unseen_op,
            make_digest(b"WAL:POST-REQ", b"post-recovery"),
            make_digest(b"WAL:POST-INTENT", b"post-recovery"),
            1_770_000_900,
            1_770_001_200,
            post_recovery_state,
        )
        .expect("novo commit pós-recuperação deve ser aceito e persistido");
    assert_eq!(
        recovered
            .latest_formal_state("default")
            .expect("consulta do estado pós-recuperação"),
        Some(post_recovery_state)
    );
}

#[test]
fn ledger_enforces_wal_synchronous_full_and_recovers_after_abrupt_drop() {
    let tmp = tempfile::tempdir().expect("criar diretório temporário");
    let db_path = tmp.path().join("attestation_ledger.sqlite");

    let ledger = AttestationLedger::open(&db_path)
        .expect("abrir AttestationLedger em disco com política WAL/FULL");
    let snapshot = ledger
        .durability_snapshot()
        .expect("ler snapshot de durabilidade no open");
    assert_eq!(
        snapshot.journal_mode, "wal",
        "AttestationLedger em disco deve impor PRAGMA journal_mode = WAL"
    );
    assert_eq!(
        snapshot.synchronous, 2,
        "AttestationLedger em disco deve impor PRAGMA synchronous = FULL (2)"
    );
    assert_eq!(
        snapshot.foreign_keys, 1,
        "AttestationLedger em disco deve impor PRAGMA foreign_keys = ON (1)"
    );

    let genesis = make_state(950_000, 900_000, 800_000, 0, 1_770_000_000);
    assert!(
        ledger
            .seed_genesis_if_empty("default", genesis)
            .expect("semear estado gênese"),
        "primeira semeadura gênese deve retornar true"
    );

    // Mantém uma transação de leitura ativa em conexão auxiliar para impedir que o SQLite
    // execute auto-checkpoint/truncamento do arquivo -wal durante os commits seguintes,
    // permitindo capturar um instantâneo cru de crash com frames pendentes no WAL.
    let reader = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .expect("abrir conexão auxiliar somente leitura");
    reader
        .execute_batch("BEGIN DEFERRED;")
        .expect("iniciar transação de leitura");
    let initial_rows: i64 = reader
        .query_row("SELECT COUNT(*) FROM committed_formal_state;", [], |r| {
            r.get(0)
        })
        .expect("fixar snapshot de leitura");
    assert_eq!(initial_rows, 1);

    let op_1 = make_digest(b"WAL:OP", b"op-1");
    let op_2 = make_digest(b"WAL:OP", b"op-2");
    let op_3 = make_digest(b"WAL:OP", b"op-3");
    let unseen_op = make_digest(b"WAL:OP", b"op-unseen");

    let state_1 = make_state(952_000, 902_000, 805_000, 0, 1_770_000_100);
    let state_2 = make_state(955_000, 906_000, 812_000, 0, 1_770_000_200);
    let state_3 = make_state(960_000, 910_000, 825_000, 0, 1_770_000_300);

    for (tag, op_id, state) in [
        (b"1".as_slice(), op_1, state_1),
        (b"2".as_slice(), op_2, state_2),
        (b"3".as_slice(), op_3, state_3),
    ] {
        ledger
            .commit_attestation_atomically(
                "default",
                op_id,
                make_digest(b"WAL:REQ", tag),
                make_digest(b"WAL:INTENT", tag),
                state.committed_at,
                state.committed_at + 300,
                state,
            )
            .expect("commit atômico de estado formal e replay_journal");
    }

    // Confirma que o arquivo -wal contém frames gravados não truncados.
    let wal_path = db_path.with_extension("sqlite-wal");
    assert!(
        wal_path.exists(),
        "arquivo WAL deve existir em disco após commits sem checkpoint"
    );
    let wal_len = fs::metadata(&wal_path)
        .expect("metadados do arquivo -wal")
        .len();
    assert!(
        wal_len > 0,
        "arquivo WAL deve conter frames não truncados antes da queda simulada"
    );

    // Simula queda abrupta real (SIGKILL / perda de energia): copia apenas o arquivo principal
    // e o -wal pendente (sem chamar wal_checkpoint_truncate e sem copiar -shm) para outro local.
    let crash_dir = tempfile::tempdir().expect("diretório de recuperação de crash");
    let crash_db_path = crash_dir.path().join("crash_recovered.sqlite");
    let crash_wal_path = crash_db_path.with_extension("sqlite-wal");
    fs::copy(&db_path, &crash_db_path).expect("copiar arquivo principal do banco");
    fs::copy(&wal_path, &crash_wal_path).expect("copiar arquivo -wal não truncado");

    // Descarta o ledger original abruptamente sem chamar `wal_checkpoint_truncate`.
    drop(ledger);
    drop(reader);

    // 1. Recuperação a partir da cópia crua com WAL não truncado (simulação de SIGKILL).
    assert_recovered_ledger_integrity(&crash_db_path, state_3, &[op_1, op_2, op_3], unseen_op);

    // 2. Recuperação ao reabrir diretamente o arquivo original após drop abrupto sem checkpoint explícito.
    assert_recovered_ledger_integrity(&db_path, state_3, &[op_1, op_2, op_3], unseen_op);
}

#[test]
fn durability_policy_fails_closed_when_pragmas_are_relaxed() {
    let relaxed_synchronous = SqliteDurabilitySnapshot {
        journal_mode: "wal".to_string(),
        synchronous: 1, // NORMAL
        foreign_keys: 1,
    };
    let err = SqliteDurabilityPolicy::verify_snapshot(&relaxed_synchronous, true)
        .expect_err("synchronous=NORMAL deve falhar fechado");
    assert!(
        matches!(err, LedgerError::DurabilityViolation(_))
            && err.to_string().contains("FAIL_CLOSED"),
        "esperado DurabilityViolation com FAIL_CLOSED, obtido: {err}"
    );

    let off_synchronous = SqliteDurabilitySnapshot {
        journal_mode: "wal".to_string(),
        synchronous: 0, // OFF
        foreign_keys: 1,
    };
    assert!(matches!(
        SqliteDurabilityPolicy::verify_snapshot(&off_synchronous, true),
        Err(LedgerError::DurabilityViolation(_))
    ));

    let non_wal_on_disk = SqliteDurabilitySnapshot {
        journal_mode: "delete".to_string(),
        synchronous: 2,
        foreign_keys: 1,
    };
    assert!(matches!(
        SqliteDurabilityPolicy::verify_snapshot(&non_wal_on_disk, true),
        Err(LedgerError::DurabilityViolation(_))
    ));

    let fk_disabled = SqliteDurabilitySnapshot {
        journal_mode: "wal".to_string(),
        synchronous: 2,
        foreign_keys: 0,
    };
    assert!(matches!(
        SqliteDurabilityPolicy::verify_snapshot(&fk_disabled, true),
        Err(LedgerError::DurabilityViolation(_))
    ));

    // Banco em memória continua permitido em testes unitários, exigindo synchronous=FULL e foreign_keys=ON.
    let mem_ledger = AttestationLedger::open_in_memory().expect("abrir ledger em memória");
    let mem_snapshot = mem_ledger
        .durability_snapshot()
        .expect("ler snapshot em memória");
    assert_eq!(mem_snapshot.synchronous, 2);
    assert_eq!(mem_snapshot.foreign_keys, 1);
}

#[test]
fn file_anchor_store_reuses_fd_preserves_jsonl_schema_and_recovers_after_rotation() {
    use arkhe_attestation_daemon::{AnchorPersistence, FileAnchorStore};
    use serde_json::Value;

    let tmp = tempfile::tempdir().expect("criar diretório temporário de âncoras");
    let anchor_path = tmp.path().join("anchors").join("evidential.anchor.jsonl");
    let store = FileAnchorStore::new(anchor_path.clone());

    let assert_jsonl_line = |raw_line: &str,
                             expected_record: Digest32,
                             expected_root: Digest32,
                             expected_leaf: usize,
                             expected_ref: &str| {
        let parsed: Value =
            serde_json::from_str(raw_line).expect("linha de âncora deve ser JSON válido");
        let obj = parsed
            .as_object()
            .expect("registro de âncora deve ser um objeto JSON");
        assert_eq!(
            obj.len(),
            4,
            "schema JSONL de âncora deve conter exatamente 4 campos"
        );
        assert_eq!(
            obj.get("record_hash").and_then(Value::as_str),
            Some(expected_record.to_hex().as_str())
        );
        assert_eq!(
            obj.get("mmr_root").and_then(Value::as_str),
            Some(expected_root.to_hex().as_str())
        );
        assert_eq!(
            obj.get("leaf_index").and_then(Value::as_u64),
            Some(expected_leaf as u64)
        );
        assert_eq!(
            obj.get("anchor_ref").and_then(Value::as_str),
            Some(expected_ref)
        );
    };

    // 1. Múltiplas persistências consecutivas reutilizando o FD em cache.
    let mut initial_records = Vec::new();
    for leaf_idx in 0..3usize {
        let rec = make_digest(b"ANCHOR:REC", format!("leaf-{leaf_idx}").as_bytes());
        let root = make_digest(b"ANCHOR:ROOT", format!("root-{leaf_idx}").as_bytes());
        let anchor_ref = store
            .persist_anchor(rec, root, leaf_idx)
            .expect("persistir âncora consecutiva");
        assert_eq!(
            anchor_ref,
            format!(
                "file-anchor:{}:{}:{}",
                anchor_path.display(),
                leaf_idx,
                root.to_hex()
            )
        );
        initial_records.push((rec, root, leaf_idx, anchor_ref));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&anchor_path)
            .expect("metadados do arquivo de âncora")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "arquivo de âncora recém-criado deve possuir permissão estrita 0600"
        );
    }

    let initial_content = fs::read_to_string(&anchor_path).expect("ler arquivo de âncora inicial");
    let initial_lines: Vec<&str> = initial_content.lines().collect();
    assert_eq!(initial_lines.len(), 3);
    for (line, (rec, root, leaf_idx, anchor_ref)) in initial_lines.iter().zip(&initial_records) {
        assert_jsonl_line(line, *rec, *root, *leaf_idx, anchor_ref);
    }

    // 2. Rotação do arquivo de âncora + invalidação do handle em cache.
    let rotated_path = tmp.path().join("anchors").join("evidential.anchor.jsonl.1");
    fs::rename(&anchor_path, &rotated_path).expect("rotacionar arquivo de âncora");
    store.invalidate_handle();

    let rec_3 = make_digest(b"ANCHOR:REC", b"leaf-3");
    let root_3 = make_digest(b"ANCHOR:ROOT", b"root-3");
    let ref_3 = store
        .persist_anchor(rec_3, root_3, 3)
        .expect("reabrir arquivo após rotação");
    let rec_4 = make_digest(b"ANCHOR:REC", b"leaf-4");
    let root_4 = make_digest(b"ANCHOR:ROOT", b"root-4");
    let ref_4 = store
        .persist_anchor(rec_4, root_4, 4)
        .expect("persistir segunda âncora pós-rotação");

    let rotated_lines: Vec<String> = fs::read_to_string(&rotated_path)
        .expect("ler arquivo rotacionado")
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(
        rotated_lines.len(),
        3,
        "arquivo rotacionado não deve receber novas escritas após invalidação do FD"
    );

    let post_rotation_content =
        fs::read_to_string(&anchor_path).expect("ler novo arquivo de âncora pós-rotação");
    let post_rotation_lines: Vec<&str> = post_rotation_content.lines().collect();
    assert_eq!(post_rotation_lines.len(), 2);
    assert_jsonl_line(post_rotation_lines[0], rec_3, root_3, 3, &ref_3);
    assert_jsonl_line(post_rotation_lines[1], rec_4, root_4, 4, &ref_4);

    // 3. Remoção do arquivo + invalidação do handle e reconciliação atômica seguida de nova escrita.
    fs::remove_file(&anchor_path).expect("remover arquivo de âncora");
    store.invalidate_handle();

    let rec_0_new = make_digest(b"ANCHOR:REC", b"post-remove-0");
    let root_0_new = make_digest(b"ANCHOR:ROOT", b"post-remove-root-0");
    let ref_0_new = store
        .persist_anchor(rec_0_new, root_0_new, 0)
        .expect("recriar arquivo de âncora após remoção");

    let rec_orphan = make_digest(b"ANCHOR:REC", b"orphan-1");
    let root_orphan = make_digest(b"ANCHOR:ROOT", b"orphan-root-1");
    store
        .persist_anchor(rec_orphan, root_orphan, 1)
        .expect("persistir âncora órfã para reconciliação");

    let reconciled = store
        .reconcile_with_wal_tip(1)
        .expect("reconciliar âncora órfã");
    assert_eq!(reconciled, 1);

    // Nova persistência na mesma instância deve escrever no arquivo reconciliado (não no inode antigo).
    let rec_1_post = make_digest(b"ANCHOR:REC", b"post-reconcile-1");
    let root_1_post = make_digest(b"ANCHOR:ROOT", b"post-reconcile-root-1");
    let ref_1_post = store
        .persist_anchor(rec_1_post, root_1_post, 1)
        .expect("persistir âncora após reconciliação na mesma instância");

    let final_content = fs::read_to_string(&anchor_path).expect("ler arquivo final reconciliado");
    let final_lines: Vec<&str> = final_content.lines().collect();
    assert_eq!(
        final_lines.len(),
        2,
        "arquivo reconciliado deve conter folha 0 retida e nova folha 1 gravada no novo inode"
    );
    assert_jsonl_line(final_lines[0], rec_0_new, root_0_new, 0, &ref_0_new);
    assert_jsonl_line(final_lines[1], rec_1_post, root_1_post, 1, &ref_1_post);
}

#[test]
fn ledger_latest_formal_state_rejects_bit_flip_tampering_fail_closed() {
    let tmp = tempfile::tempdir().expect("criar diretório temporário para teste DB-T01");
    let db_path = tmp.path().join("tampered_state.sqlite");

    let ledger = AttestationLedger::open(&db_path).expect("abrir AttestationLedger em disco");
    let genesis = make_state(950_000, 900_000, 800_000, 0, 1_770_000_000);
    assert!(ledger
        .seed_genesis_if_empty("default", genesis)
        .expect("semear estado gênese"));

    let committed = make_state(960_000, 910_000, 825_000, 1, 1_770_000_100);
    ledger
        .commit_attestation_atomically(
            "default",
            make_digest(b"DB-T01:OP", b"op-1"),
            make_digest(b"DB-T01:REQ", b"req-1"),
            make_digest(b"DB-T01:INTENT", b"intent-1"),
            1_770_000_100,
            1_770_000_400,
            committed,
        )
        .expect("persistir estado formal íntegro");

    assert_eq!(
        ledger
            .latest_formal_state("default")
            .expect("leitura de estado íntegro deve ter sucesso"),
        Some(committed)
    );

    // 1. Adulteração de 1 bit em `safety_e6` diretamente no SQLite.
    let raw_conn = Connection::open(&db_path).expect("abrir conexão direta ao SQLite");
    let (row_id, original_safety, original_digest): (i64, i64, String) = raw_conn
        .query_row(
            "SELECT id, safety_e6, state_digest
             FROM committed_formal_state
             WHERE scope = 'default'
             ORDER BY id DESC
             LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("ler registro mais recente diretamente do SQLite");

    raw_conn
        .execute(
            "UPDATE committed_formal_state SET safety_e6 = ?1 WHERE id = ?2",
            rusqlite::params![original_safety ^ 1, row_id],
        )
        .expect("aplicar bit-flip em safety_e6 diretamente no SQLite");

    let safety_err = ledger
        .latest_formal_state("default")
        .expect_err("bit-flip em safety_e6 deve falhar fechado na leitura do estado formal");
    match &safety_err {
        LedgerError::StateIntegrityViolation {
            scope,
            expected,
            actual,
        } => {
            assert_eq!(scope, "default");
            assert_eq!(actual, &original_digest);
            assert_ne!(expected, actual);
        }
        other => panic!("esperado LedgerError::StateIntegrityViolation, obtido: {other:?}"),
    }
    assert!(
        safety_err.to_string().contains("FAIL_CLOSED"),
        "mensagem de erro deve conter FAIL_CLOSED: {safety_err}"
    );

    // 2. Restaura `safety_e6` e inverte 1 bit no `state_digest` diretamente no SQLite.
    let mut digest_bytes = original_digest.as_bytes().to_vec();
    digest_bytes[0] = if digest_bytes[0] == b'0' { b'1' } else { b'0' };
    let tampered_digest =
        String::from_utf8(digest_bytes).expect("digest adulterado permanece ASCII válido");
    assert_ne!(tampered_digest, original_digest);

    raw_conn
        .execute(
            "UPDATE committed_formal_state SET safety_e6 = ?1, state_digest = ?2 WHERE id = ?3",
            rusqlite::params![original_safety, &tampered_digest, row_id],
        )
        .expect("aplicar bit-flip em state_digest diretamente no SQLite");

    let digest_err = ledger
        .latest_formal_state("default")
        .expect_err("bit-flip em state_digest deve falhar fechado na leitura do estado formal");
    match &digest_err {
        LedgerError::StateIntegrityViolation {
            scope,
            expected,
            actual,
        } => {
            assert_eq!(scope, "default");
            assert_eq!(expected, &original_digest);
            assert_eq!(actual, &tampered_digest);
        }
        other => panic!("esperado LedgerError::StateIntegrityViolation, obtido: {other:?}"),
    }
    assert!(
        digest_err.to_string().contains("FAIL_CLOSED"),
        "mensagem de erro deve conter FAIL_CLOSED: {digest_err}"
    );
}

#[test]
fn ledger_rejects_out_of_range_u64_and_negative_sqlite_integers_fail_closed() {
    let tmp = tempfile::tempdir().expect("criar diretório temporário para teste de faixa inteira");
    let db_path = tmp.path().join("range_violation.sqlite");

    let ledger = AttestationLedger::open(&db_path).expect("abrir AttestationLedger em disco");
    let overflow_u64 = (i64::MAX as u64) + 1;

    // 1. `seed_genesis_if_empty` deve rejeitar u64 > i64::MAX sem gravar no banco.
    let invalid_genesis = make_state(overflow_u64, 900_000, 800_000, 0, 1_770_000_000);
    let genesis_err = ledger
        .seed_genesis_if_empty("default", invalid_genesis)
        .expect_err("seed_genesis_if_empty deve rejeitar safety_e6 > i64::MAX");
    assert!(
        matches!(
            genesis_err,
            LedgerError::IntegerRangeViolation { field: "safety_e6" }
        ),
        "esperado IntegerRangeViolation(safety_e6), obtido: {genesis_err:?}"
    );
    assert!(genesis_err.to_string().contains("FAIL_CLOSED"));
    assert_eq!(
        ledger
            .latest_formal_state("default")
            .expect("razão deve permanecer vazio após rejeição de gênese"),
        None
    );

    // 2. Semeia gênese válido e verifica rejeição em `commit_attestation_atomically` sem poluir replay_journal.
    let valid_genesis = make_state(950_000, 900_000, 800_000, 0, 1_770_000_000);
    assert!(ledger
        .seed_genesis_if_empty("default", valid_genesis)
        .expect("semear gênese válido"));

    let rejected_op = make_digest(b"DB-T01:RANGE-OP", b"overflow-violations");
    let invalid_next = make_state(960_000, 910_000, 825_000, overflow_u64, 1_770_000_100);
    let commit_err = ledger
        .commit_attestation_atomically(
            "default",
            rejected_op,
            make_digest(b"DB-T01:RANGE-REQ", b"req-overflow"),
            make_digest(b"DB-T01:RANGE-INTENT", b"intent-overflow"),
            1_770_000_100,
            1_770_000_400,
            invalid_next,
        )
        .expect_err("commit_attestation_atomically deve rejeitar violations > i64::MAX");
    assert!(
        matches!(
            commit_err,
            LedgerError::IntegerRangeViolation {
                field: "violations"
            }
        ),
        "esperado IntegerRangeViolation(violations), obtido: {commit_err:?}"
    );
    assert!(commit_err.to_string().contains("FAIL_CLOSED"));
    assert!(
        !ledger
            .has_replayed(rejected_op)
            .expect("consulta ao replay_journal após erro de faixa"),
        "operation_id rejeitado por violação de faixa não pode ser persistido no replay_journal"
    );
    assert_eq!(
        ledger
            .latest_formal_state("default")
            .expect("estado formal deve permanecer no gênese válido"),
        Some(valid_genesis)
    );

    // 3. Inteiro negativo adulterado diretamente no SQLite deve falhar fechado em `latest_formal_state`.
    let raw_conn = Connection::open(&db_path).expect("abrir conexão direta ao SQLite");
    raw_conn
        .execute(
            "UPDATE committed_formal_state SET utility_e6 = -1 WHERE scope = 'default'",
            [],
        )
        .expect("injetar inteiro negativo em utility_e6 no SQLite");

    let negative_err = ledger
        .latest_formal_state("default")
        .expect_err("inteiro negativo adulterado no SQLite deve falhar fechado");
    assert!(
        matches!(
            negative_err,
            LedgerError::IntegerRangeViolation {
                field: "utility_e6"
            }
        ),
        "esperado IntegerRangeViolation(utility_e6), obtido: {negative_err:?}"
    );
    assert!(negative_err.to_string().contains("FAIL_CLOSED"));
}
