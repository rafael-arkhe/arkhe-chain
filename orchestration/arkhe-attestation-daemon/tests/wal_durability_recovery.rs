//! Testes de consumidor/integração do contrato de durabilidade SQLite WAL
//! (`journal_mode = WAL`, `synchronous = FULL`, `foreign_keys = ON`) e recuperação
//! pós-queda abrupta sem `wal_checkpoint_truncate`, preservando integridade de estado
//! formal e bloqueio de replay (`INV-ARKHE-07`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use arkhe_attestation_daemon::{
    detect_wait_for_deadlock_cycle, verify_serializable_write_skew, AttestationLedger, LedgerError,
    PersistedFormalState, SqliteDurabilityPolicy, SqliteDurabilitySnapshot,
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
    let tmp = tempfile::tempdir().expect("criar diretório temporário");
    let db_path = tmp.path().join("tamper_check.sqlite");

    let ledger = AttestationLedger::open(&db_path).expect("abrir ledger em disco");
    let genesis = make_state(950_000, 900_000, 800_000, 0, 1_770_000_000);
    assert!(ledger
        .seed_genesis_if_empty("default", genesis)
        .expect("semear estado gênese"));
    let committed = make_state(955_000, 905_000, 815_000, 1, 1_770_000_100);
    ledger
        .commit_attestation_atomically(
            "default",
            make_digest(b"TAMPER:OP", b"op-1"),
            make_digest(b"TAMPER:REQ", b"req-1"),
            make_digest(b"TAMPER:INTENT", b"intent-1"),
            1_770_000_100,
            1_770_000_400,
            committed,
        )
        .expect("persistir estado formal íntegro");

    assert_eq!(
        ledger
            .latest_formal_state("default")
            .expect("leitura de estado íntegro deve passar"),
        Some(committed)
    );

    let raw_conn = Connection::open(&db_path).expect("abrir conexão SQLite direta para simulação");
    let (row_id, original_digest): (i64, String) = raw_conn
        .query_row(
            "SELECT id, state_digest FROM committed_formal_state WHERE scope = 'default' ORDER BY id DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("ler id e state_digest originais");

    // 1. Bit-flip silencioso no payload numérico (safety_e6) sem alterar state_digest.
    raw_conn
        .execute(
            "UPDATE committed_formal_state SET safety_e6 = ?1 WHERE id = ?2",
            rusqlite::params![(committed.state.safety_e6 as i64) ^ 1, row_id],
        )
        .expect("injetar bit-flip em safety_e6");

    let payload_tamper_err = ledger
        .latest_formal_state("default")
        .expect_err("bit-flip em safety_e6 deve falhar fechado na verificação de state_digest");
    assert!(
        matches!(
            &payload_tamper_err,
            LedgerError::StateIntegrityViolation {
                scope,
                stored,
                expected,
            } if scope == "default" && stored == &original_digest && stored != expected
        ) && payload_tamper_err.to_string().contains("FAIL_CLOSED"),
        "esperado StateIntegrityViolation com FAIL_CLOSED, obtido: {payload_tamper_err:?}"
    );

    // 2. Restaura payload e injeta bit-flip diretamente na coluna state_digest.
    let mut flipped_digest = original_digest.clone().into_bytes();
    flipped_digest[0] = if flipped_digest[0] == b'0' {
        b'1'
    } else {
        b'0'
    };
    let flipped_digest = String::from_utf8(flipped_digest).expect("digest hex válido");

    raw_conn
        .execute(
            "UPDATE committed_formal_state SET safety_e6 = ?1, state_digest = ?2 WHERE id = ?3",
            rusqlite::params![committed.state.safety_e6 as i64, flipped_digest, row_id],
        )
        .expect("injetar bit-flip em state_digest");

    let digest_tamper_err = ledger
        .latest_formal_state("default")
        .expect_err("bit-flip em state_digest deve falhar fechado");
    assert!(
        matches!(
            &digest_tamper_err,
            LedgerError::StateIntegrityViolation {
                scope,
                stored,
                expected,
            } if scope == "default" && stored == &flipped_digest && expected == &original_digest
        ) && digest_tamper_err.to_string().contains("FAIL_CLOSED"),
        "esperado StateIntegrityViolation com FAIL_CLOSED, obtido: {digest_tamper_err:?}"
    );

    // 3. Restaura o digest original e confirma que a leitura íntegra volta a passar.
    raw_conn
        .execute(
            "UPDATE committed_formal_state SET state_digest = ?1 WHERE id = ?2",
            rusqlite::params![original_digest, row_id],
        )
        .expect("restaurar state_digest original");
    assert_eq!(
        ledger
            .latest_formal_state("default")
            .expect("leitura após restauração deve passar"),
        Some(committed)
    );
}

#[test]
fn ledger_rejects_out_of_range_u64_and_negative_sqlite_integers_fail_closed() {
    let tmp = tempfile::tempdir().expect("criar diretório temporário");
    let db_path = tmp.path().join("int_range_check.sqlite");

    let ledger = AttestationLedger::open(&db_path).expect("abrir ledger em disco");
    let overflow_u64 = (i64::MAX as u64) + 1;

    // 1. Escrita gênese com u64 > i64::MAX deve falhar fechado em qualquer campo numérico.
    let overflow_cases = [
        (
            "safety_e6",
            make_state(overflow_u64, 900_000, 800_000, 0, 1_770_000_000),
        ),
        (
            "utility_e6",
            make_state(950_000, overflow_u64, 800_000, 0, 1_770_000_000),
        ),
        (
            "capability_e6",
            make_state(950_000, 900_000, overflow_u64, 0, 1_770_000_000),
        ),
        (
            "violations",
            make_state(950_000, 900_000, 800_000, u64::MAX, 1_770_000_000),
        ),
    ];

    for (expected_field, bad_state) in overflow_cases {
        let err = ledger
            .seed_genesis_if_empty("default", bad_state)
            .expect_err("seed_genesis_if_empty com u64 > i64::MAX deve falhar fechado");
        assert!(
            matches!(
                &err,
                LedgerError::IntegerRangeViolation { field, .. } if *field == expected_field
            ) && err.to_string().contains("FAIL_CLOSED"),
            "esperado IntegerRangeViolation para {expected_field}, obtido: {err:?}"
        );
    }
    assert_eq!(
        ledger
            .latest_formal_state("default")
            .expect("escopo deve permanecer vazio após rejeições"),
        None
    );

    // 2. Semeia estado gênese válido e valida rejeição de u64 > i64::MAX em commit_attestation_atomically.
    let genesis = make_state(950_000, 900_000, 800_000, 0, 1_770_000_000);
    assert!(ledger
        .seed_genesis_if_empty("default", genesis)
        .expect("semear estado gênese válido"));

    let rejected_op = make_digest(b"RANGE:OP", b"overflow-op");
    let commit_err = ledger
        .commit_attestation_atomically(
            "default",
            rejected_op,
            make_digest(b"RANGE:REQ", b"overflow-req"),
            make_digest(b"RANGE:INTENT", b"overflow-intent"),
            1_770_000_100,
            1_770_000_400,
            make_state(955_000, 905_000, 815_000, overflow_u64, 1_770_000_100),
        )
        .expect_err("commit_attestation_atomically com u64 > i64::MAX deve falhar fechado");
    assert!(
        matches!(
            &commit_err,
            LedgerError::IntegerRangeViolation { field, .. } if *field == "violations"
        ) && commit_err.to_string().contains("FAIL_CLOSED"),
        "esperado IntegerRangeViolation em violations, obtido: {commit_err:?}"
    );
    assert!(
        !ledger
            .has_replayed(rejected_op)
            .expect("consultar replay_journal"),
        "operation_id rejeitado por faixa de inteiro não deve ser gravado no replay_journal"
    );
    assert_eq!(
        ledger
            .latest_formal_state("default")
            .expect("estado gênese deve permanecer intacto"),
        Some(genesis)
    );

    // 3. Leitura com inteiros negativos no SQLite deve falhar fechado em vez de truncar para 0.
    let raw_conn = Connection::open(&db_path).expect("abrir conexão SQLite direta");
    let row_id: i64 = raw_conn
        .query_row(
            "SELECT id FROM committed_formal_state WHERE scope = 'default' ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .expect("ler id da linha gênese");

    let negative_columns = [
        ("safety_e6", genesis.state.safety_e6 as i64),
        ("utility_e6", genesis.state.utility_e6 as i64),
        ("capability_e6", genesis.state.capability_e6 as i64),
        ("violations", genesis.violations as i64),
    ];

    for (column, original_val) in negative_columns {
        raw_conn
            .execute(
                &format!("UPDATE committed_formal_state SET {column} = -1 WHERE id = ?1"),
                rusqlite::params![row_id],
            )
            .expect("injetar inteiro negativo no SQLite");

        let read_err = ledger
            .latest_formal_state("default")
            .expect_err("inteiro negativo no SQLite deve falhar fechado em latest_formal_state");
        assert!(
            matches!(
                &read_err,
                LedgerError::IntegerRangeViolation { field, value }
                    if *field == column && value == "-1"
            ) && read_err.to_string().contains("FAIL_CLOSED"),
            "esperado IntegerRangeViolation para coluna {column}, obtido: {read_err:?}"
        );

        raw_conn
            .execute(
                &format!("UPDATE committed_formal_state SET {column} = ?1 WHERE id = ?2"),
                rusqlite::params![original_val, row_id],
            )
            .expect("restaurar coluna original");
    }

    assert_eq!(
        ledger
            .latest_formal_state("default")
            .expect("estado restaurado deve voltar a passar"),
        Some(genesis)
    );
}

#[tokio::test]
async fn evidential_service_open_rejects_tampered_mmr_root_leaf_index_or_pending_anchor_fail_closed(
) {
    use std::sync::Arc;

    use arkhe_attestation_daemon::{
        EvidentialError, EvidentialService, EvidentialSigningKey, FileAnchorStore,
    };
    use arkhe_core::{WorkloadAttestationKind, WorkloadIdentity};
    use arkhe_wormgraph::WormGraph;

    async fn assert_reopen_wal_err(
        db_path: &Path,
        anchor_path: &Path,
        key_path: &Path,
        label: &str,
    ) {
        let key = EvidentialSigningKey::load_or_create(key_path).expect("carregar chave ML-DSA-65");
        let store = Arc::new(FileAnchorStore::new(anchor_path.to_path_buf()));
        let err = match Box::pin(EvidentialService::open(db_path, key, store)).await {
            Ok(_) => panic!("reabertura com {label} deve falhar fechado"),
            Err(err) => err,
        };
        assert!(
            matches!(err, EvidentialError::WalSqlite(_)) && err.to_string().contains("FAIL_CLOSED"),
            "esperado EvidentialError::WalSqlite com FAIL_CLOSED para {label}, obtido: {err:?}"
        );
    }

    let tmp = tempfile::tempdir().expect("criar diretório temporário");
    let db_path = tmp.path().join("evidential_wal_tamper.sqlite");
    let anchor_path = tmp.path().join("evidential_wal_tamper.anchor.jsonl");
    let key_path = tmp.path().join("evidential_wal_tamper.mldsa65.key");
    let signing_key =
        EvidentialSigningKey::load_or_create(&key_path).expect("criar chave ML-DSA-65");
    let expected_pk_hex = hex::encode(signing_key.public_key_bytes());

    let wi = WorkloadIdentity::new(
        "spiffe://arkhe.local/ns/evidential/sa/wal-tamper-test".to_string(),
        make_digest(b"EV:TAMPER:BIN", b"bin-0"),
        Some(make_digest(b"EV:TAMPER:MODEL", b"model-0")),
        WorkloadAttestationKind::Tee,
        make_digest(b"EV:TAMPER:QUOTE", b"quote-0"),
    )
    .expect("WorkloadIdentity válida");

    let env_0 = WormGraph::build_canonical_envelope(
        "WalTamperTest",
        make_digest(b"EV:TAMPER:SUBJ", b"0"),
        make_digest(b"EV:TAMPER:PAY", b"0"),
        None,
        vec![],
    );
    let env_1 = WormGraph::build_canonical_envelope(
        "WalTamperTest",
        make_digest(b"EV:TAMPER:SUBJ", b"1"),
        make_digest(b"EV:TAMPER:PAY", b"1"),
        None,
        vec![env_0.record_hash],
    );

    let anchor_store = Arc::new(FileAnchorStore::new(anchor_path.clone()));
    let service = Box::pin(EvidentialService::open(&db_path, signing_key, anchor_store))
        .await
        .expect("abrir EvidentialService com WAL durável");

    let receipt_0 = Box::pin(service.append(env_0.clone(), Some(wi.clone())))
        .await
        .expect("persistir envelope 0");
    let receipt_1 = Box::pin(service.append(env_1.clone(), Some(wi.clone())))
        .await
        .expect("persistir envelope 1");
    assert_eq!(receipt_0.leaf_index, 0);
    assert_eq!(receipt_1.leaf_index, 1);
    assert_eq!(
        receipt_0.public_key_hex, expected_pk_hex,
        "recibo inicial deve usar chave ML-DSA-65 esperada"
    );
    drop(service);

    let raw_conn = Connection::open(&db_path).expect("abrir conexão SQLite direta");
    let (seq_id, orig_record_hash, orig_mmr_root, orig_leaf_index, orig_anchor_ref, orig_wi_json): (
        i64,
        String,
        String,
        i64,
        String,
        String,
    ) = raw_conn
        .query_row(
            "SELECT seq, record_hash, mmr_root, leaf_index, anchor_ref, workload_identity_json \
             FROM evidential_records ORDER BY seq DESC LIMIT 1",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .expect("ler metadados originais da última linha");

    let flip_first_hex = |hex_str: &str| -> String {
        let mut bytes = hex_str.as_bytes().to_vec();
        bytes[0] = if bytes[0] == b'0' { b'1' } else { b'0' };
        String::from_utf8(bytes).expect("hex válido")
    };
    let flipped_root = flip_first_hex(&orig_mmr_root);
    let flipped_record_hash = flip_first_hex(&orig_record_hash);

    let restore_row = |conn: &Connection| {
        conn.execute(
            "UPDATE evidential_records \
             SET record_hash = ?1, mmr_root = ?2, leaf_index = ?3, anchor_ref = ?4, workload_identity_json = ?5 \
             WHERE seq = ?6",
            rusqlite::params![
                orig_record_hash,
                orig_mmr_root,
                orig_leaf_index,
                orig_anchor_ref,
                orig_wi_json,
                seq_id
            ],
        )
        .expect("restaurar metadados originais");
    };

    let tamper_cases: [(&str, &str, String); 7] = [
        (
            "mmr_root adulterado",
            "UPDATE evidential_records SET mmr_root = ?1 WHERE seq = ?2",
            flipped_root,
        ),
        (
            "leaf_index negativo",
            "UPDATE evidential_records SET leaf_index = CAST(?1 AS INTEGER) WHERE seq = ?2",
            "-1".to_string(),
        ),
        (
            "leaf_index fora de sequência",
            "UPDATE evidential_records SET leaf_index = CAST(?1 AS INTEGER) WHERE seq = ?2",
            "99".to_string(),
        ),
        (
            "anchor_ref PENDING_ANCHOR",
            "UPDATE evidential_records SET anchor_ref = ?1 WHERE seq = ?2",
            "PENDING_ANCHOR".to_string(),
        ),
        (
            "anchor_ref vazio",
            "UPDATE evidential_records SET anchor_ref = ?1 WHERE seq = ?2",
            String::new(),
        ),
        (
            "record_hash divergente",
            "UPDATE evidential_records SET record_hash = ?1 WHERE seq = ?2",
            flipped_record_hash,
        ),
        (
            "workload_identity_json corrompido",
            "UPDATE evidential_records SET workload_identity_json = ?1 WHERE seq = ?2",
            "{corrompido".to_string(),
        ),
    ];

    for (label, sql, value) in &tamper_cases {
        raw_conn
            .execute(sql, rusqlite::params![value, seq_id])
            .expect("injetar adulteração no SQLite WAL");
        Box::pin(assert_reopen_wal_err(
            &db_path,
            &anchor_path,
            &key_path,
            label,
        ))
        .await;
        restore_row(&raw_conn);
    }

    let recovered = Box::pin(EvidentialService::open(
        &db_path,
        EvidentialSigningKey::load_or_create(&key_path).expect("carregar chave de recuperação"),
        Arc::new(FileAnchorStore::new(anchor_path.clone())),
    ))
    .await
    .expect("reabertura após restauração dos metadados deve passar");

    // Adulteração em runtime de leaf_index negativo ou PENDING_ANCHOR deve falhar fechado
    // no retry idempotente (execute_load_persisted_meta_blocking), impedindo assinatura ML-DSA-65.
    let runtime_tamper_cases = [
        (
            "leaf_index negativo no retry",
            "UPDATE evidential_records SET leaf_index = -1 WHERE seq = ?1",
        ),
        (
            "PENDING_ANCHOR no retry",
            "UPDATE evidential_records SET anchor_ref = 'PENDING_ANCHOR' WHERE seq = ?1",
        ),
    ];
    for (label, sql) in runtime_tamper_cases {
        raw_conn
            .execute(sql, rusqlite::params![seq_id])
            .expect("injetar adulteração em runtime");
        let retry_err = Box::pin(recovered.append(env_1.clone(), Some(wi.clone())))
            .await
            .expect_err("retry idempotente com metadados adulterados deve falhar fechado");
        assert!(
            matches!(retry_err, EvidentialError::WalSqlite(_))
                && retry_err.to_string().contains("FAIL_CLOSED"),
            "esperado WalSqlite FAIL_CLOSED para {label}, obtido: {retry_err:?}"
        );
        restore_row(&raw_conn);
    }

    let retry_ok = Box::pin(recovered.append(env_1, Some(wi)))
        .await
        .expect("retry idempotente após restauração deve emitir recibo válido");
    assert_eq!(retry_ok.leaf_index, 1);
    assert_eq!(retry_ok.mmr_root, receipt_1.mmr_root);
}

#[test]
fn file_anchor_store_reconcile_rejects_unknown_json_fields_fail_closed() {
    use arkhe_attestation_daemon::{AnchorPersistence, FileAnchorStore};

    let tmp = tempfile::tempdir().expect("criar diretório temporário de âncoras");
    let anchor_path = tmp.path().join("f01_strict.anchor.jsonl");
    let store = FileAnchorStore::new(anchor_path.clone());

    for leaf_idx in 0..3usize {
        let rec = make_digest(b"F01:REC", format!("leaf-{leaf_idx}").as_bytes());
        let root = make_digest(b"F01:ROOT", format!("root-{leaf_idx}").as_bytes());
        store
            .persist_anchor(rec, root, leaf_idx)
            .expect("persistir linha válida de âncora");
    }

    // Injeta campo extra F0.1 em linha intermediária do arquivo .anchor.
    let original = fs::read_to_string(&anchor_path).expect("ler arquivo de âncora");
    let mut lines: Vec<String> = original.lines().map(String::from).collect();
    assert_eq!(lines.len(), 3);
    let mut middle: serde_json::Value =
        serde_json::from_str(&lines[1]).expect("parse da linha intermediária");
    middle
        .as_object_mut()
        .expect("objeto JSON")
        .insert("unexpected_f01_field".to_string(), serde_json::json!(true));
    lines[1] = serde_json::to_string(&middle).expect("serializar linha adulterada");
    fs::write(&anchor_path, format!("{}\n", lines.join("\n")))
        .expect("gravar arquivo de âncora com campo desconhecido");

    let err = store
        .reconcile_with_wal_tip(2)
        .expect_err("campo extra F0.1 em linha intermediária deve ser rejeitado fail-closed");
    assert!(
        err.contains("fail-closed") && err.contains("unexpected_f01_field"),
        "esperado erro fail-closed mencionando campo desconhecido F0.1, obtido: {err}"
    );
}

#[test]
fn ledger_read_only_snapshot_rejects_all_mutations_fail_closed() {
    let tmp = tempfile::tempdir().expect("criar diretório temporário");
    let db_path = tmp.path().join("ro_snapshot_ledger.sqlite");
    let missing_path = tmp.path().join("does_not_exist.sqlite");

    // 1. Abrir snapshot somente-leitura sobre caminho inexistente falha fechado e não cria arquivo.
    assert!(
        AttestationLedger::open_read_only_snapshot(&missing_path).is_err(),
        "open_read_only_snapshot sobre arquivo inexistente deve falhar fechado"
    );
    assert!(
        !missing_path.exists(),
        "open_read_only_snapshot jamais pode criar arquivo SQLite em disco"
    );

    // 2. Cria razão leitura-escrita, semeia gênese e grava um commit atômico.
    let rw_ledger = AttestationLedger::open(&db_path).expect("abrir ledger leitura-escrita");
    assert!(!rw_ledger.is_read_only());
    assert!(
        !rw_ledger
            .query_only_enabled()
            .expect("ler PRAGMA query_only em modo RW"),
        "ledger leitura-escrita não deve ter PRAGMA query_only ativado"
    );

    let genesis = make_state(950_000, 900_000, 800_000, 0, 1_770_000_000);
    assert!(rw_ledger
        .seed_genesis_if_empty("default", genesis)
        .expect("semear estado gênese"));

    let op_1 = make_digest(b"RO-SNAP:OP", b"op-1");
    let req_1 = make_digest(b"RO-SNAP:REQ", b"req-1");
    let intent_1 = make_digest(b"RO-SNAP:INTENT", b"intent-1");
    let model_1 = make_digest(b"RO-SNAP:MODEL", b"model-1");
    let committed_1 = make_state(958_000, 912_000, 822_000, 0, 1_770_000_120);
    rw_ledger
        .commit_attestation_with_model_digest_atomically(
            "default",
            op_1,
            req_1,
            intent_1,
            1_770_000_120,
            1_770_000_420,
            committed_1,
            Some(model_1),
        )
        .expect("commit atômico em modo leitura-escrita deve suceder");

    // 3. Abre snapshot somente-leitura (`DB-T19`) e valida leituras íntegras + `PRAGMA query_only = ON`.
    let ro_snapshot = AttestationLedger::open_read_only_snapshot(&db_path)
        .expect("abrir snapshot somente-leitura deve suceder sobre banco existente");
    assert!(ro_snapshot.is_read_only());
    assert!(
        ro_snapshot
            .query_only_enabled()
            .expect("ler PRAGMA query_only no snapshot RO"),
        "snapshot somente-leitura deve manter PRAGMA query_only = ON"
    );
    ro_snapshot
        .health_check()
        .expect("health_check somente-leitura deve suceder");
    assert_eq!(
        ro_snapshot
            .latest_formal_state("default")
            .expect("leitura de latest_formal_state no snapshot RO"),
        Some(committed_1)
    );
    assert!(
        ro_snapshot
            .has_replayed(op_1)
            .expect("leitura de has_replayed no snapshot RO"),
        "op_1 já persistida deve ser visível no snapshot RO"
    );
    let journal_entry = ro_snapshot
        .replay_journal_entry(op_1)
        .expect("leitura de replay_journal_entry no snapshot RO")
        .expect("entrada de op_1 deve existir");
    assert_eq!(journal_entry.operation_id, op_1);
    assert_eq!(journal_entry.request_identity, req_1);
    assert_eq!(journal_entry.intent_digest, intent_1);
    assert_eq!(journal_entry.model_attestation_digest, Some(model_1));

    // 4. Todas as tentativas de mutação no snapshot RO devem falhar fechado (DB-T19).
    let seed_existing_err = ro_snapshot
        .seed_genesis_if_empty("default", genesis)
        .expect_err("seed_genesis_if_empty em escopo existente deve falhar fechado em RO");
    assert!(
        matches!(seed_existing_err, LedgerError::ReadOnlySnapshotViolation(_))
            && seed_existing_err.to_string().contains("FAIL_CLOSED"),
        "esperado ReadOnlySnapshotViolation com FAIL_CLOSED, obtido: {seed_existing_err:?}"
    );

    let seed_new_err = ro_snapshot
        .seed_genesis_if_empty("other-scope", genesis)
        .expect_err("seed_genesis_if_empty em novo escopo deve falhar fechado em RO");
    assert!(
        matches!(seed_new_err, LedgerError::ReadOnlySnapshotViolation(_))
            && seed_new_err.to_string().contains("FAIL_CLOSED"),
        "esperado ReadOnlySnapshotViolation com FAIL_CLOSED, obtido: {seed_new_err:?}"
    );

    let op_2 = make_digest(b"RO-SNAP:OP", b"op-2-blocked");
    let blocked_state = make_state(970_000, 920_000, 840_000, 0, 1_770_000_240);
    let commit_err = ro_snapshot
        .commit_attestation_atomically(
            "default",
            op_2,
            make_digest(b"RO-SNAP:REQ", b"req-2"),
            make_digest(b"RO-SNAP:INTENT", b"intent-2"),
            1_770_000_240,
            1_770_000_540,
            blocked_state,
        )
        .expect_err("commit_attestation_atomically deve falhar fechado em snapshot RO");
    assert!(
        matches!(commit_err, LedgerError::ReadOnlySnapshotViolation(_))
            && commit_err.to_string().contains("FAIL_CLOSED"),
        "esperado ReadOnlySnapshotViolation com FAIL_CLOSED, obtido: {commit_err:?}"
    );

    let commit_model_err = ro_snapshot
        .commit_attestation_with_model_digest_atomically(
            "default",
            op_2,
            make_digest(b"RO-SNAP:REQ", b"req-2"),
            make_digest(b"RO-SNAP:INTENT", b"intent-2"),
            1_770_000_240,
            1_770_000_540,
            blocked_state,
            Some(make_digest(b"RO-SNAP:MODEL", b"model-2")),
        )
        .expect_err("commit_attestation_with_model_digest_atomically deve falhar fechado em RO");
    assert!(
        matches!(commit_model_err, LedgerError::ReadOnlySnapshotViolation(_))
            && commit_model_err.to_string().contains("FAIL_CLOSED"),
        "esperado ReadOnlySnapshotViolation com FAIL_CLOSED, obtido: {commit_model_err:?}"
    );

    let wal_trunc_err = ro_snapshot
        .wal_checkpoint_truncate()
        .expect_err("wal_checkpoint_truncate deve falhar fechado em snapshot RO");
    assert!(
        matches!(wal_trunc_err, LedgerError::ReadOnlySnapshotViolation(_))
            && wal_trunc_err.to_string().contains("FAIL_CLOSED"),
        "esperado ReadOnlySnapshotViolation com FAIL_CLOSED, obtido: {wal_trunc_err:?}"
    );

    // 5. Confirma que o estado persistido no razão permanece 100% inalterado após todas as recusas.
    assert_eq!(
        rw_ledger
            .latest_formal_state("default")
            .expect("estado no ledger RW deve permanecer intacto"),
        Some(committed_1)
    );
    assert_eq!(
        rw_ledger
            .latest_formal_state("other-scope")
            .expect("novo escopo bloqueado não deve existir"),
        None
    );
    assert!(
        !rw_ledger
            .has_replayed(op_2)
            .expect("op_2 bloqueada não pode constar no replay_journal"),
        "mutação bloqueada em modo RO não pode deixar vestígio no replay_journal"
    );
    assert!(!ro_snapshot
        .has_replayed(op_2)
        .expect("op_2 bloqueada não deve constar no snapshot RO"));
}

#[test]
fn ledger_init_rejects_schema_drift_and_incompatible_migration_fail_closed() {
    use arkhe_attestation_daemon::ObservedColumnInfo;

    // 1. Contrato puro `verify_schema_contract` rejeita tabela ausente, coluna removida,
    //    tipo incompatível, relaxamento de NOT NULL, perda de PRIMARY KEY e coluna inesperada.
    let empty_err = AttestationLedger::verify_schema_contract(
        "committed_formal_state",
        AttestationLedger::COMMITTED_FORMAL_STATE_SCHEMA,
        &[],
    )
    .expect_err("tabela ausente deve falhar fechado em verify_schema_contract");
    assert!(
        matches!(
            &empty_err,
            LedgerError::SchemaDriftViolation {
                table: "committed_formal_state",
                ..
            }
        ) && empty_err.to_string().contains("FAIL_CLOSED"),
        "esperado SchemaDriftViolation FAIL_CLOSED para tabela ausente, obtido: {empty_err:?}"
    );

    let extra_col_observed: Vec<ObservedColumnInfo> =
        AttestationLedger::COMMITTED_FORMAL_STATE_SCHEMA
            .iter()
            .map(|spec| ObservedColumnInfo {
                name: spec.name.to_string(),
                declared_type: spec.declared_type.to_string(),
                not_null: spec.required_not_null,
                primary_key: spec.required_primary_key,
            })
            .chain(std::iter::once(ObservedColumnInfo {
                name: "unexpected_migration_col".to_string(),
                declared_type: "TEXT".to_string(),
                not_null: false,
                primary_key: false,
            }))
            .collect();
    let extra_err = AttestationLedger::verify_schema_contract(
        "committed_formal_state",
        AttestationLedger::COMMITTED_FORMAL_STATE_SCHEMA,
        &extra_col_observed,
    )
    .expect_err("coluna inesperada deve falhar fechado em verify_schema_contract");
    assert!(
        matches!(
            &extra_err,
            LedgerError::SchemaDriftViolation {
                table: "committed_formal_state",
                detail,
            } if detail.contains("unexpected_migration_col")
        ) && extra_err.to_string().contains("FAIL_CLOSED"),
        "esperado SchemaDriftViolation para coluna inesperada, obtido: {extra_err:?}"
    );

    let tmp = tempfile::tempdir().expect("criar diretório temporário para testes de schema drift");

    // 2. Migração incompatível removendo coluna obrigatória (`state_digest`) em `committed_formal_state`.
    let missing_col_db = tmp.path().join("drift_missing_col.sqlite");
    {
        let raw = Connection::open(&missing_col_db).expect("criar banco com coluna ausente");
        raw.execute_batch(
            "CREATE TABLE committed_formal_state (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 scope TEXT NOT NULL,
                 safety_e6 INTEGER NOT NULL,
                 utility_e6 INTEGER NOT NULL,
                 capability_e6 INTEGER NOT NULL,
                 violations INTEGER NOT NULL,
                 committed_at INTEGER NOT NULL
             );",
        )
        .expect("criar committed_formal_state sem state_digest");
    }
    let missing_err = match AttestationLedger::open(&missing_col_db) {
        Ok(_) => panic!("open deve falhar fechado quando state_digest está ausente"),
        Err(err) => err,
    };
    assert!(
        matches!(
            &missing_err,
            LedgerError::SchemaDriftViolation {
                table: "committed_formal_state",
                detail,
            } if detail.contains("state_digest")
        ) && missing_err.to_string().contains("FAIL_CLOSED"),
        "esperado SchemaDriftViolation para state_digest ausente, obtido: {missing_err:?}"
    );

    // 3. Migração incompatível alterando tipo de coluna obrigatória (`safety_e6 TEXT`).
    let wrong_type_db = tmp.path().join("drift_wrong_type.sqlite");
    {
        let raw = Connection::open(&wrong_type_db).expect("criar banco com tipo incompatível");
        raw.execute_batch(
            "CREATE TABLE committed_formal_state (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 scope TEXT NOT NULL,
                 safety_e6 TEXT NOT NULL,
                 utility_e6 INTEGER NOT NULL,
                 capability_e6 INTEGER NOT NULL,
                 violations INTEGER NOT NULL,
                 state_digest TEXT NOT NULL,
                 committed_at INTEGER NOT NULL
             );",
        )
        .expect("criar committed_formal_state com safety_e6 TEXT");
    }
    let wrong_type_err = match AttestationLedger::open(&wrong_type_db) {
        Ok(_) => panic!("open deve falhar fechado quando safety_e6 possui tipo TEXT"),
        Err(err) => err,
    };
    assert!(
        matches!(
            &wrong_type_err,
            LedgerError::SchemaDriftViolation {
                table: "committed_formal_state",
                detail,
            } if detail.contains("safety_e6")
        ) && wrong_type_err.to_string().contains("FAIL_CLOSED"),
        "esperado SchemaDriftViolation para tipo incompatível em safety_e6, obtido: {wrong_type_err:?}"
    );

    // 4. Migração incompatível relaxando NOT NULL em `scope`.
    let nullable_db = tmp.path().join("drift_nullable_scope.sqlite");
    {
        let raw = Connection::open(&nullable_db).expect("criar banco com scope anulável");
        raw.execute_batch(
            "CREATE TABLE committed_formal_state (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 scope TEXT,
                 safety_e6 INTEGER NOT NULL,
                 utility_e6 INTEGER NOT NULL,
                 capability_e6 INTEGER NOT NULL,
                 violations INTEGER NOT NULL,
                 state_digest TEXT NOT NULL,
                 committed_at INTEGER NOT NULL
             );",
        )
        .expect("criar committed_formal_state com scope sem NOT NULL");
    }
    let nullable_err = match AttestationLedger::open(&nullable_db) {
        Ok(_) => panic!("open deve falhar fechado quando scope perde NOT NULL"),
        Err(err) => err,
    };
    assert!(
        matches!(
            &nullable_err,
            LedgerError::SchemaDriftViolation {
                table: "committed_formal_state",
                detail,
            } if detail.contains("scope") && detail.contains("NOT NULL")
        ) && nullable_err.to_string().contains("FAIL_CLOSED"),
        "esperado SchemaDriftViolation para NOT NULL relaxado em scope, obtido: {nullable_err:?}"
    );

    // 5. Drift em `replay_journal` (tipo incompatível em `model_attestation_digest` e sem PK em `operation_id`).
    let replay_drift_db = tmp.path().join("drift_replay_journal.sqlite");
    {
        let raw = Connection::open(&replay_drift_db).expect("criar banco com replay_journal drift");
        raw.execute_batch(
            "CREATE TABLE replay_journal (
                 operation_id TEXT NOT NULL,
                 request_identity TEXT NOT NULL,
                 intent_digest TEXT NOT NULL,
                 issued_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL,
                 model_attestation_digest INTEGER
             );",
        )
        .expect("criar replay_journal com drift");
    }
    let replay_err = match AttestationLedger::open(&replay_drift_db) {
        Ok(_) => panic!("open deve falhar fechado para drift em replay_journal"),
        Err(err) => err,
    };
    assert!(
        matches!(
            &replay_err,
            LedgerError::SchemaDriftViolation {
                table: "replay_journal",
                ..
            }
        ) && replay_err.to_string().contains("FAIL_CLOSED"),
        "esperado SchemaDriftViolation em replay_journal, obtido: {replay_err:?}"
    );

    // 6. Banco com `replay_journal` corrompido (sem `intent_digest` e sem `model_attestation_digest`)
    //    deve falhar fechado sem aplicar ALTER TABLE silenciosamente.
    let no_mutate_db = tmp.path().join("drift_no_silent_alter.sqlite");
    {
        let raw =
            Connection::open(&no_mutate_db).expect("criar banco com replay_journal incompleto");
        raw.execute_batch(
            "CREATE TABLE replay_journal (
                 operation_id TEXT PRIMARY KEY,
                 request_identity TEXT NOT NULL,
                 issued_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL
             );",
        )
        .expect("criar replay_journal sem intent_digest");
    }
    let no_mutate_err = match AttestationLedger::open(&no_mutate_db) {
        Ok(_) => panic!("open deve falhar fechado quando intent_digest está ausente"),
        Err(err) => err,
    };
    assert!(
        matches!(
            &no_mutate_err,
            LedgerError::SchemaDriftViolation {
                table: "replay_journal",
                detail,
            } if detail.contains("intent_digest")
        ),
        "esperado SchemaDriftViolation para intent_digest ausente, obtido: {no_mutate_err:?}"
    );
    {
        let raw = Connection::open(&no_mutate_db).expect("reabrir banco para conferir não mutação");
        let mut stmt = raw
            .prepare("PRAGMA table_info(replay_journal);")
            .expect("preparar PRAGMA table_info");
        let cols: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .expect("ler colunas")
            .collect::<Result<Vec<_>, _>>()
            .expect("coletar nomes de colunas");
        assert!(
            !cols.iter().any(|c| c == "model_attestation_digest"),
            "open fail-closed não pode aplicar ALTER TABLE em replay_journal com schema drift"
        );
    }

    // 7. `open_read_only_snapshot` também valida `PRAGMA table_info` fail-closed para tabela ausente e tipo incompatível.
    let ro_missing_table_db = tmp.path().join("ro_missing_table.sqlite");
    {
        let raw = Connection::open(&ro_missing_table_db).expect("criar banco sem replay_journal");
        raw.execute_batch(
            "CREATE TABLE committed_formal_state (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 scope TEXT NOT NULL,
                 safety_e6 INTEGER NOT NULL,
                 utility_e6 INTEGER NOT NULL,
                 capability_e6 INTEGER NOT NULL,
                 violations INTEGER NOT NULL,
                 state_digest TEXT NOT NULL,
                 committed_at INTEGER NOT NULL
             );",
        )
        .expect("criar apenas committed_formal_state");
    }
    let ro_missing_err = match AttestationLedger::open_read_only_snapshot(&ro_missing_table_db) {
        Ok(_) => panic!("open_read_only_snapshot deve falhar fechado quando replay_journal falta"),
        Err(err) => err,
    };
    assert!(
        matches!(
            &ro_missing_err,
            LedgerError::SchemaDriftViolation {
                table: "replay_journal",
                ..
            }
        ) && ro_missing_err.to_string().contains("FAIL_CLOSED"),
        "esperado SchemaDriftViolation em open_read_only_snapshot, obtido: {ro_missing_err:?}"
    );

    let ro_wrong_type_err = match AttestationLedger::open_read_only_snapshot(&wrong_type_db) {
        Ok(_) => panic!("open_read_only_snapshot deve falhar fechado para tipo incompatível"),
        Err(err) => err,
    };
    assert!(
        matches!(
            &ro_wrong_type_err,
            LedgerError::SchemaDriftViolation {
                table: "committed_formal_state",
                detail,
            } if detail.contains("safety_e6")
        ) && ro_wrong_type_err.to_string().contains("FAIL_CLOSED"),
        "esperado SchemaDriftViolation em open_read_only_snapshot para safety_e6, obtido: {ro_wrong_type_err:?}"
    );
}

#[test]
fn ledger_mvcc_snapshot_blocks_uncommitted_dirty_reads() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    let tmp = tempfile::tempdir().expect("criar diretório temporário para DB-T05");
    let db_path = tmp.path().join("mvcc_dirty_read_isolation.sqlite");

    let ledger = AttestationLedger::open(&db_path).expect("abrir ledger em modo WAL");
    let genesis = make_state(950_000, 900_000, 800_000, 0, 1_770_000_000);
    assert!(ledger
        .seed_genesis_if_empty("default", genesis)
        .expect("semear estado gênese"));

    let op_1 = make_digest(b"MVCC:OP", b"committed-1");
    let committed_1 = make_state(955_000, 905_000, 810_000, 0, 1_770_000_100);
    ledger
        .commit_attestation_atomically(
            "default",
            op_1,
            make_digest(b"MVCC:REQ", b"req-1"),
            make_digest(b"MVCC:INTENT", b"intent-1"),
            1_770_000_100,
            1_770_000_400,
            committed_1,
        )
        .expect("commit inicial confirmado");

    let ro_snapshot = AttestationLedger::open_read_only_snapshot(&db_path)
        .expect("abrir snapshot somente-leitura concorrente");

    let uncommitted_op = make_digest(b"MVCC:OP", b"uncommitted-dirty");
    let uncommitted_req = make_digest(b"MVCC:REQ", b"uncommitted-req");
    let uncommitted_intent = make_digest(b"MVCC:INTENT", b"uncommitted-intent");
    let uncommitted_digest = make_digest(b"MVCC:DIRTY-DIGEST", b"uncommitted-state");

    let writer_inserted = Arc::new(Barrier::new(2));
    let reader_verified_inflight = Arc::new(Barrier::new(2));
    let writer_rolled_back = Arc::new(Barrier::new(2));

    let writer_db_path = db_path.clone();
    let b_inserted = Arc::clone(&writer_inserted);
    let b_verified = Arc::clone(&reader_verified_inflight);
    let b_rolled_back = Arc::clone(&writer_rolled_back);

    let writer_handle = thread::spawn(move || {
        let conn = Connection::open(&writer_db_path).expect("abrir conexão escritora concorrente");
        conn.execute_batch("BEGIN IMMEDIATE;")
            .expect("iniciar transação de escrita sem commit");
        conn.execute(
            "INSERT INTO replay_journal
                (operation_id, request_identity, intent_digest, issued_at, expires_at, model_attestation_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
            rusqlite::params![
                uncommitted_op.to_hex(),
                uncommitted_req.to_hex(),
                uncommitted_intent.to_hex(),
                1_770_000_200i64,
                1_770_000_500i64,
            ],
        )
        .expect("inserir entrada não confirmada no replay_journal");
        conn.execute(
            "INSERT INTO committed_formal_state
                (scope, safety_e6, utility_e6, capability_e6, violations, state_digest, committed_at)
             VALUES ('default', 999999, 999999, 999999, 0, ?1, 1770000200)",
            rusqlite::params![uncommitted_digest.to_hex()],
        )
        .expect("inserir estado formal não confirmado");

        // Sinaliza que os dados não confirmados estão em voo na transação paralela.
        b_inserted.wait();
        // Aguarda leitores concorrentes comprovarem ausência de dirty read.
        b_verified.wait();

        conn.execute_batch("ROLLBACK;")
            .expect("abortar transação não confirmada");
        b_rolled_back.wait();
    });

    // 1. Enquanto a transação escritora está aberta sem commit, nenhum leitor observa dirty reads.
    writer_inserted.wait();

    assert_eq!(
        ro_snapshot
            .latest_formal_state("default")
            .expect("leitura MVCC em snapshot RO durante escrita em voo"),
        Some(committed_1),
        "snapshot RO não pode observar estado formal não confirmado (dirty read)"
    );
    assert!(
        !ro_snapshot
            .has_replayed(uncommitted_op)
            .expect("consulta has_replayed no snapshot RO durante escrita em voo"),
        "snapshot RO não pode observar operation_id de transação não confirmada"
    );
    assert_eq!(
        ro_snapshot
            .replay_journal_entry(uncommitted_op)
            .expect("consulta replay_journal_entry no snapshot RO"),
        None
    );
    assert_eq!(
        ledger
            .latest_formal_state("default")
            .expect("leitura MVCC no ledger principal durante escrita em voo"),
        Some(committed_1),
        "ledger principal não pode observar estado formal não confirmado (dirty read)"
    );
    assert!(
        !ledger
            .has_replayed(uncommitted_op)
            .expect("consulta has_replayed no ledger principal durante escrita em voo"),
        "ledger principal não pode observar operation_id de transação não confirmada"
    );

    reader_verified_inflight.wait();

    // 2. Após ROLLBACK da transação concorrente, nenhum dado abortado vaza.
    writer_rolled_back.wait();
    writer_handle
        .join()
        .expect("thread escritora deve encerrar sem pânico");

    assert_eq!(
        ro_snapshot
            .latest_formal_state("default")
            .expect("leitura pós-rollback no snapshot RO"),
        Some(committed_1),
        "estado após ROLLBACK deve permanecer idêntico ao último commit confirmado"
    );
    assert!(!ro_snapshot
        .has_replayed(uncommitted_op)
        .expect("operation_id abortada não pode existir após ROLLBACK"));

    // 3. Novo commit legítimo passa a ser visível após confirmação atômica.
    let op_2 = make_digest(b"MVCC:OP", b"committed-2");
    let committed_2 = make_state(962_000, 914_000, 825_000, 0, 1_770_000_300);
    ledger
        .commit_attestation_atomically(
            "default",
            op_2,
            make_digest(b"MVCC:REQ", b"req-2"),
            make_digest(b"MVCC:INTENT", b"intent-2"),
            1_770_000_300,
            1_770_000_600,
            committed_2,
        )
        .expect("commit legítimo após rollback deve suceder");
    assert_eq!(
        ro_snapshot
            .latest_formal_state("default")
            .expect("snapshot RO deve observar novo estado após commit"),
        Some(committed_2)
    );
    assert!(ro_snapshot
        .has_replayed(op_2)
        .expect("op_2 confirmada deve ser visível no snapshot RO"));
}

#[test]
fn ledger_wal_snapshot_blocks_phantom_reads_across_repeated_range_queries() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    let tmp = tempfile::tempdir().expect("criar diretório temporário para DB-T07");
    let db_path = tmp.path().join("wal_snapshot_phantom_reads.sqlite");

    let ledger = AttestationLedger::open(&db_path).expect("abrir ledger em modo WAL");
    let genesis = make_state(950_000, 900_000, 800_000, 0, 1_770_000_000);
    assert!(ledger
        .seed_genesis_if_empty("scope-range", genesis)
        .expect("semear estado gênese"));

    let op_1 = make_digest(b"PHANTOM:OP", b"op-1");
    let op_2 = make_digest(b"PHANTOM:OP", b"op-2");
    let state_1 = make_state(951_000, 901_000, 802_000, 0, 1_770_000_100);
    let state_2 = make_state(952_000, 902_000, 804_000, 0, 1_770_000_200);
    for (tag, op_id, st) in [
        (b"1".as_slice(), op_1, state_1),
        (b"2".as_slice(), op_2, state_2),
    ] {
        ledger
            .commit_attestation_atomically(
                "scope-range",
                op_id,
                make_digest(b"PHANTOM:REQ", tag),
                make_digest(b"PHANTOM:INTENT", tag),
                st.committed_at,
                st.committed_at + 300,
                st,
            )
            .expect("commit inicial no intervalo");
    }

    let query_state_range = |conn: &Connection| -> Vec<(i64, i64, i64)> {
        let mut stmt = conn
            .prepare(
                "SELECT id, safety_e6, committed_at
                 FROM committed_formal_state
                 WHERE scope = 'scope-range'
                   AND committed_at BETWEEN 1770000000 AND 1770000999
                 ORDER BY id ASC",
            )
            .expect("preparar consulta de intervalo em committed_formal_state");
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .expect("executar consulta de intervalo em committed_formal_state")
            .collect::<Result<Vec<_>, _>>()
            .expect("coletar linhas de committed_formal_state")
    };

    let query_journal_range = |conn: &Connection| -> Vec<(String, i64)> {
        let mut stmt = conn
            .prepare(
                "SELECT operation_id, issued_at
                 FROM replay_journal
                 WHERE issued_at BETWEEN 1770000000 AND 1770000999
                 ORDER BY operation_id ASC",
            )
            .expect("preparar consulta de intervalo em replay_journal");
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("executar consulta de intervalo em replay_journal")
            .collect::<Result<Vec<_>, _>>()
            .expect("coletar linhas de replay_journal")
    };

    // 1. Abre conexão somente-leitura e fixa snapshot WAL antes das inserções concorrentes.
    let reader = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .expect("abrir conexão leitora em modo snapshot WAL");
    reader
        .execute_batch("PRAGMA query_only = ON; BEGIN DEFERRED;")
        .expect("iniciar transação de snapshot WAL somente-leitura");

    let first_state_rows = query_state_range(&reader);
    let first_journal_rows = query_journal_range(&reader);
    assert_eq!(
        first_state_rows.len(),
        3,
        "snapshot inicial deve conter gênese + 2 commits no intervalo"
    );
    assert_eq!(
        first_journal_rows.len(),
        2,
        "snapshot inicial deve conter 2 entradas no replay_journal no intervalo"
    );

    // 2. Thread escritora concorrente confirma 2 novas linhas dentro do mesmo intervalo consultado.
    let op_phantom_1 = make_digest(b"PHANTOM:OP", b"phantom-1");
    let op_phantom_2 = make_digest(b"PHANTOM:OP", b"phantom-2");
    let phantom_state_1 = make_state(956_000, 906_000, 812_000, 0, 1_770_000_350);
    let phantom_state_2 = make_state(960_000, 910_000, 820_000, 0, 1_770_000_450);

    let writer_committed = Arc::new(Barrier::new(2));
    let writer_db_path = db_path.clone();
    let b_committed = Arc::clone(&writer_committed);

    let writer_handle = thread::spawn(move || {
        let concurrent_ledger =
            AttestationLedger::open(&writer_db_path).expect("abrir ledger na thread escritora");
        for (tag, op_id, st) in [
            (b"p1".as_slice(), op_phantom_1, phantom_state_1),
            (b"p2".as_slice(), op_phantom_2, phantom_state_2),
        ] {
            concurrent_ledger
                .commit_attestation_atomically(
                    "scope-range",
                    op_id,
                    make_digest(b"PHANTOM:REQ", tag),
                    make_digest(b"PHANTOM:INTENT", tag),
                    st.committed_at,
                    st.committed_at + 300,
                    st,
                )
                .expect("commit concorrente dentro do intervalo consultado");
        }
        b_committed.wait();
    });

    writer_committed.wait();
    writer_handle
        .join()
        .expect("thread escritora concorrente deve encerrar sem pânico");

    // 3. Consultas repetidas no mesmo snapshot WAL devem retornar conjunto idêntico (zero phantom reads).
    let second_state_rows = query_state_range(&reader);
    let second_journal_rows = query_journal_range(&reader);
    assert_eq!(
        second_state_rows, first_state_rows,
        "consulta repetida no mesmo snapshot WAL não pode observar linhas fantasma em committed_formal_state"
    );
    assert_eq!(
        second_journal_rows, first_journal_rows,
        "consulta repetida no mesmo snapshot WAL não pode observar linhas fantasma em replay_journal"
    );

    // 4. Ao encerrar o snapshot antigo, novo snapshot observa as linhas confirmadas concorrentemente.
    reader
        .execute_batch("COMMIT;")
        .expect("encerrar transação de snapshot WAL");

    let post_snapshot_state_rows = query_state_range(&reader);
    let post_snapshot_journal_rows = query_journal_range(&reader);
    assert_eq!(
        post_snapshot_state_rows.len(),
        first_state_rows.len() + 2,
        "novo snapshot após fechamento do anterior deve observar os 2 novos estados confirmados"
    );
    assert_eq!(
        post_snapshot_journal_rows.len(),
        first_journal_rows.len() + 2,
        "novo snapshot após fechamento do anterior deve observar as 2 novas entradas do replay_journal"
    );

    let ro_after = AttestationLedger::open_read_only_snapshot(&db_path)
        .expect("abrir snapshot RO após commits concorrentes");
    assert_eq!(
        ro_after
            .latest_formal_state("scope-range")
            .expect("consultar estado mais recente pós-snapshot"),
        Some(phantom_state_2)
    );
    assert!(ro_after
        .has_replayed(op_phantom_1)
        .expect("op_phantom_1 deve estar visível no novo snapshot RO"));
    assert!(ro_after
        .has_replayed(op_phantom_2)
        .expect("op_phantom_2 deve estar visível no novo snapshot RO"));
}

#[test]
fn ledger_ssi_blocks_write_skew_rw_antidependency_cycle_fail_closed() {
    // 1. Ciclo clássico de write skew (R(tx1) ∩ W(tx2) ≠ ∅ e R(tx2) ∩ W(tx1) ≠ ∅)
    //    deve abortar tx2 de forma determinística e fail-closed.
    let classic_err = verify_serializable_write_skew(
        "tx-1",
        &["scope-ssi-a", "scope-ssi-b"],
        &["scope-ssi-a"],
        "tx-2",
        &["scope-ssi-a", "scope-ssi-b"],
        &["scope-ssi-b"],
    )
    .expect_err("ciclo clássico de write skew deve falhar fechado com SerializationConflict");
    assert!(
        matches!(
            &classic_err,
            LedgerError::SerializationConflict {
                tx1_id,
                tx2_id,
                detail,
            } if tx1_id == "tx-1"
                && tx2_id == "tx-2"
                && detail.contains("scope-ssi-a")
                && detail.contains("scope-ssi-b")
        ) && classic_err.to_string().contains("FAIL_CLOSED")
            && classic_err.to_string().contains("DB-T06"),
        "esperado SerializationConflict com FAIL_CLOSED e DB-T06, obtido: {classic_err:?}"
    );

    // 2. Ciclo assimétrico de rw-antidependência (tx-a lê k1/escreve k2; tx-b lê k2/escreve k1).
    let asymmetric_err = verify_serializable_write_skew(
        "tx-a",
        &["oncall:alice"],
        &["oncall:bob"],
        "tx-b",
        &["oncall:bob"],
        &["oncall:alice"],
    )
    .expect_err("ciclo assimétrico de rw-antidependência deve falhar fechado");
    assert!(
        matches!(
            &asymmetric_err,
            LedgerError::SerializationConflict {
                tx1_id,
                tx2_id,
                ..
            } if tx1_id == "tx-a" && tx2_id == "tx-b"
        ) && asymmetric_err.to_string().contains("FAIL_CLOSED"),
        "esperado SerializationConflict para ciclo assimétrico, obtido: {asymmetric_err:?}"
    );

    // 3. Entradas inválidas (ID de transação ou chave vazia/em branco) devem falhar fechado.
    let empty_tx_err = verify_serializable_write_skew(
        "   ",
        &["scope-ssi-a"],
        &["scope-ssi-a"],
        "tx-2",
        &["scope-ssi-b"],
        &["scope-ssi-b"],
    )
    .expect_err("identificador de transação vazio deve falhar fechado");
    assert!(matches!(
        empty_tx_err,
        LedgerError::SerializationConflict { .. }
    ));

    let empty_key_err = verify_serializable_write_skew(
        "tx-1",
        &[""],
        &["scope-ssi-a"],
        "tx-2",
        &["scope-ssi-b"],
        &["scope-ssi-b"],
    )
    .expect_err("chave vazia no conjunto de leitura/escrita deve falhar fechado");
    assert!(matches!(
        empty_key_err,
        LedgerError::SerializationConflict { .. }
    ));

    // 4. Controles positivos serializáveis (sem ciclo de rw-antidependência):
    //    4a. Conjuntos disjuntos.
    verify_serializable_write_skew(
        "tx-1",
        &["scope-ssi-a"],
        &["scope-ssi-a"],
        "tx-2",
        &["scope-ssi-b"],
        &["scope-ssi-b"],
    )
    .expect("transações disjuntas são serializáveis");

    //    4b. Antidependência unidirecional (tx-1 -> tx-2): R(tx1) ∩ W(tx2) ≠ ∅, R(tx2) ∩ W(tx1) = ∅.
    verify_serializable_write_skew(
        "tx-1",
        &["scope-ssi-a", "scope-ssi-b"],
        &["scope-ssi-a"],
        "tx-2",
        &["scope-ssi-b"],
        &["scope-ssi-b"],
    )
    .expect("antidependência unidirecional tx1 -> tx2 é serializável");

    //    4c. Antidependência unidirecional reversa (tx-2 -> tx-1): R(tx2) ∩ W(tx1) ≠ ∅, R(tx1) ∩ W(tx2) = ∅.
    verify_serializable_write_skew(
        "tx-1",
        &["scope-ssi-a"],
        &["scope-ssi-a"],
        "tx-2",
        &["scope-ssi-a", "scope-ssi-b"],
        &["scope-ssi-b"],
    )
    .expect("antidependência unidirecional tx2 -> tx1 é serializável");

    //    4d. Leitores concorrentes somente-leitura.
    verify_serializable_write_skew(
        "tx-ro-1",
        &["scope-ssi-a", "scope-ssi-b"],
        &[],
        "tx-ro-2",
        &["scope-ssi-a", "scope-ssi-b"],
        &[],
    )
    .expect("transações concorrentes somente-leitura são serializáveis");

    // 5. Fluxo real integrado no AttestationLedger (SQLite WAL):
    //    Invariante conjunto: ao menos um dos dois escopos ("scope-ssi-a" ou "scope-ssi-b")
    //    deve permanecer com safety_e6 >= 950_000.
    //    Ambas as transações leem o snapshot inicial (ambos 950_000) e tentam reduzir escopos
    //    distintos para 800_000. Apenas tx-1 confirma; tx-2 é abortada pelo detector SSI antes
    //    do commit, preservando o invariante conjunto.
    let tmp = tempfile::tempdir().expect("criar diretório temporário para DB-T06");
    let db_path = tmp.path().join("ssi_write_skew_isolation.sqlite");
    let ledger = AttestationLedger::open(&db_path).expect("abrir ledger em modo WAL");

    let genesis_a = make_state(950_000, 900_000, 800_000, 0, 1_770_000_000);
    let genesis_b = make_state(950_000, 900_000, 800_000, 0, 1_770_000_000);
    assert!(ledger
        .seed_genesis_if_empty("scope-ssi-a", genesis_a)
        .expect("semear gênese scope-ssi-a"));
    assert!(ledger
        .seed_genesis_if_empty("scope-ssi-b", genesis_b)
        .expect("semear gênese scope-ssi-b"));

    // Snapshot concorrente lido por tx-1 e tx-2 antes de qualquer commit: ambos veem safety_e6 = 950_000.
    let snap_a_for_tx1 = ledger
        .latest_formal_state("scope-ssi-a")
        .expect("tx-1 lê scope-ssi-a")
        .expect("scope-ssi-a existe");
    let snap_b_for_tx1 = ledger
        .latest_formal_state("scope-ssi-b")
        .expect("tx-1 lê scope-ssi-b")
        .expect("scope-ssi-b existe");
    let snap_a_for_tx2 = ledger
        .latest_formal_state("scope-ssi-a")
        .expect("tx-2 lê scope-ssi-a")
        .expect("scope-ssi-a existe");
    let snap_b_for_tx2 = ledger
        .latest_formal_state("scope-ssi-b")
        .expect("tx-2 lê scope-ssi-b")
        .expect("scope-ssi-b existe");
    assert!(snap_a_for_tx1.state.safety_e6 >= 950_000 && snap_b_for_tx1.state.safety_e6 >= 950_000);
    assert!(snap_a_for_tx2.state.safety_e6 >= 950_000 && snap_b_for_tx2.state.safety_e6 >= 950_000);

    let tx1_read_set = ["scope-ssi-a", "scope-ssi-b"];
    let tx1_write_set = ["scope-ssi-a"];
    let tx2_read_set = ["scope-ssi-a", "scope-ssi-b"];
    let tx2_write_set = ["scope-ssi-b"];

    let op_tx1 = make_digest(b"SSI:OP", b"tx-1");
    let op_tx2 = make_digest(b"SSI:OP", b"tx-2");
    let lowered_a = make_state(800_000, 900_000, 800_000, 0, 1_770_000_100);
    let lowered_b = make_state(800_000, 900_000, 800_000, 0, 1_770_000_101);

    // tx-1 confirma primeiro sua escrita em scope-ssi-a.
    ledger
        .commit_attestation_atomically(
            "scope-ssi-a",
            op_tx1,
            make_digest(b"SSI:REQ", b"tx-1"),
            make_digest(b"SSI:INTENT", b"tx-1"),
            1_770_000_100,
            1_770_000_400,
            lowered_a,
        )
        .expect("tx-1 deve confirmar no ledger");

    // Antes de confirmar tx-2 em scope-ssi-b, a barreira SSI detecta o ciclo rw-antidependência
    // e aborta tx-2 fail-closed, impedindo a violação do invariante conjunto.
    let ssi_gate = verify_serializable_write_skew(
        "tx-1",
        &tx1_read_set,
        &tx1_write_set,
        "tx-2",
        &tx2_read_set,
        &tx2_write_set,
    );
    assert!(
        matches!(ssi_gate, Err(LedgerError::SerializationConflict { .. })),
        "barreira SSI deve abortar tx-2 antes do commit: {ssi_gate:?}"
    );
    if ssi_gate.is_ok() {
        ledger
            .commit_attestation_atomically(
                "scope-ssi-b",
                op_tx2,
                make_digest(b"SSI:REQ", b"tx-2"),
                make_digest(b"SSI:INTENT", b"tx-2"),
                1_770_000_101,
                1_770_000_401,
                lowered_b,
            )
            .expect("commit de tx-2 não deveria ocorrer sob write skew");
    }

    let final_a = ledger
        .latest_formal_state("scope-ssi-a")
        .expect("ler estado final de scope-ssi-a")
        .expect("scope-ssi-a presente");
    let final_b = ledger
        .latest_formal_state("scope-ssi-b")
        .expect("ler estado final de scope-ssi-b")
        .expect("scope-ssi-b presente");

    assert_eq!(final_a, lowered_a);
    assert_eq!(final_b, genesis_b);
    assert!(
        final_a.state.safety_e6 >= 950_000 || final_b.state.safety_e6 >= 950_000,
        "invariante conjunto deve ser preservado após aborto SSI de tx-2"
    );
    assert!(ledger
        .has_replayed(op_tx1)
        .expect("op_tx1 confirmada deve constar no replay_journal"));
    assert!(
        !ledger
            .has_replayed(op_tx2)
            .expect("op_tx2 abortada por SSI não pode constar no replay_journal"),
        "tx-2 abortada por conflito de serialização não pode persistir no replay_journal"
    );
}

#[test]
fn ledger_wait_for_graph_detects_deadlock_cycle_and_aborts_fail_closed() {
    let tmp = tempfile::tempdir().expect("criar diretório temporário para DB-T08");
    let db_path = tmp.path().join("wait_for_deadlock.sqlite");

    let ledger = AttestationLedger::open(&db_path).expect("abrir ledger em modo WAL");
    let genesis = make_state(950_000, 900_000, 800_000, 0, 1_770_000_000);
    assert!(ledger
        .seed_genesis_if_empty("scope-deadlock", genesis)
        .expect("semear estado gênese"));

    // 1. Ciclo clássico de 2 transações em ordem invertida de bloqueios: tx1 -> tx2 -> tx1.
    let two_cycle = BTreeMap::from([("tx1", "tx2"), ("tx2", "tx1")]);
    let err_two = detect_wait_for_deadlock_cycle(&two_cycle, "tx1")
        .expect_err("espera mútua tx1 <-> tx2 deve abortar fail-closed");
    assert!(
        matches!(
            &err_two,
            LedgerError::DeadlockDetected {
                victim_tx,
                cycle_len: 2,
            } if victim_tx == "tx2"
        ) && err_two.to_string().contains("FAIL_CLOSED")
            && err_two.to_string().contains("DB-T08"),
        "esperado DeadlockDetected(victim_tx='tx2', cycle_len=2) com FAIL_CLOSED/DB-T08, obtido: {err_two:?}"
    );
    // Determinismo independente do nó inicial no ciclo: começar por tx2 escolhe a mesma vítima.
    let err_two_from_tx2 = detect_wait_for_deadlock_cycle(&two_cycle, "tx2")
        .expect_err("ciclo iniciado por tx2 também deve detectar deadlock");
    assert!(
        matches!(
            &err_two_from_tx2,
            LedgerError::DeadlockDetected {
                victim_tx,
                cycle_len: 2,
            } if victim_tx == "tx2"
        ),
        "seleção determinística de vítima deve ser invariante ao nó inicial: {err_two_from_tx2:?}"
    );

    // 2. Ciclo de 3 transações e grafo com prefixo entrando em ciclo (tx0 -> tx1 -> tx2 -> tx1).
    let three_cycle = BTreeMap::from([("tx1", "tx2"), ("tx2", "tx3"), ("tx3", "tx1")]);
    let err_three = detect_wait_for_deadlock_cycle(&three_cycle, "tx1")
        .expect_err("ciclo de 3 transações deve abortar fail-closed");
    assert!(matches!(
        &err_three,
        LedgerError::DeadlockDetected {
            victim_tx,
            cycle_len: 3,
        } if victim_tx == "tx3"
    ));

    let rho_graph = BTreeMap::from([("tx0", "tx1"), ("tx1", "tx2"), ("tx2", "tx1")]);
    let err_rho = detect_wait_for_deadlock_cycle(&rho_graph, "tx0")
        .expect_err("prefixo entrando em ciclo deve detectar o subciclo de tamanho 2");
    assert!(matches!(
        &err_rho,
        LedgerError::DeadlockDetected {
            victim_tx,
            cycle_len: 2,
        } if victim_tx == "tx2"
    ));

    // 3. Auto-ciclo (tx1 -> tx1) deve falhar fechado com cycle_len = 1.
    let self_cycle = BTreeMap::from([("tx1", "tx1")]);
    let err_self = detect_wait_for_deadlock_cycle(&self_cycle, "tx1")
        .expect_err("auto-ciclo tx1 -> tx1 deve falhar fechado");
    assert!(matches!(
        &err_self,
        LedgerError::DeadlockDetected {
            victim_tx,
            cycle_len: 1,
        } if victim_tx == "tx1"
    ));

    // 4. Entradas inválidas (start_tx vazio ou aresta com nó vazio/espaços) falham fechado.
    let empty_graph: BTreeMap<&str, &str> = BTreeMap::new();
    let err_empty_start = detect_wait_for_deadlock_cycle(&empty_graph, "   ")
        .expect_err("start_tx vazio/espaços deve falhar fechado");
    assert!(
        matches!(
            err_empty_start,
            LedgerError::DeadlockDetected { cycle_len: 0, .. }
        ) && err_empty_start.to_string().contains("FAIL_CLOSED")
    );

    let invalid_edge_key = BTreeMap::from([("", "tx2")]);
    assert!(matches!(
        detect_wait_for_deadlock_cycle(&invalid_edge_key, "tx1"),
        Err(LedgerError::DeadlockDetected { cycle_len: 0, .. })
    ));

    let invalid_edge_val = BTreeMap::from([("tx1", "  ")]);
    assert!(matches!(
        detect_wait_for_deadlock_cycle(&invalid_edge_val, "tx1"),
        Err(LedgerError::DeadlockDetected { cycle_len: 0, .. })
    ));

    // 5. Cadeia acíclica e transação sem aresta de espera devem ser aceitas.
    let acyclic_chain = BTreeMap::from([("tx1", "tx2"), ("tx2", "tx3")]);
    detect_wait_for_deadlock_cycle(&acyclic_chain, "tx1")
        .expect("cadeia acíclica tx1 -> tx2 -> tx3 não configura deadlock");
    detect_wait_for_deadlock_cycle(&acyclic_chain, "tx3")
        .expect("transação sem aresta de espera não configura deadlock");

    // 6. Após aborto determinístico do deadlock, o estado do razão permanece íntegro e aceita
    // commit da transação sobrevivente.
    assert_eq!(
        ledger
            .latest_formal_state("scope-deadlock")
            .expect("estado gênese deve permanecer íntegro após abortos"),
        Some(genesis)
    );
    let survivor_state = make_state(958_000, 908_000, 818_000, 0, 1_770_000_150);
    ledger
        .commit_attestation_atomically(
            "scope-deadlock",
            make_digest(b"DEADLOCK:OP", b"tx1-survivor"),
            make_digest(b"DEADLOCK:REQ", b"tx1"),
            make_digest(b"DEADLOCK:INTENT", b"tx1"),
            1_770_000_150,
            1_770_000_450,
            survivor_state,
        )
        .expect("transação sobrevivente após aborto da vítima deve confirmar no ledger");
    assert_eq!(
        ledger
            .latest_formal_state("scope-deadlock")
            .expect("consultar estado da transação sobrevivente"),
        Some(survivor_state)
    );
}
