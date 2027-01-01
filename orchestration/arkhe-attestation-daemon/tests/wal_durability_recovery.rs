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
fn ledger_mvcc_snapshot_blocks_uncommitted_dirty_reads() {
    let tmp = tempfile::tempdir().expect("criar diretório temporário");
    let db_path = tmp.path().join("mvcc_dirty_read_guard.sqlite");

    let ledger = AttestationLedger::open(&db_path).expect("abrir ledger em disco com WAL");
    let genesis = make_state(950_000, 900_000, 800_000, 0, 1_770_000_000);
    assert!(ledger
        .seed_genesis_if_empty("default", genesis)
        .expect("semear estado gênese"));

    let op_committed = make_digest(b"DB-T05:OP", b"committed-1");
    let state_committed = make_state(956_000, 908_000, 818_000, 0, 1_770_000_100);
    ledger
        .commit_attestation_atomically(
            "default",
            op_committed,
            make_digest(b"DB-T05:REQ", b"req-1"),
            make_digest(b"DB-T05:INTENT", b"intent-1"),
            1_770_000_100,
            1_770_000_400,
            state_committed,
        )
        .expect("persistir estado confirmado em LP_commit_seq");

    let ro_reader = AttestationLedger::open_read_only_snapshot(&db_path)
        .expect("abrir leitor concorrente somente-leitura");
    assert_eq!(
        ro_reader
            .latest_formal_state("default")
            .expect("leitura inicial no snapshot RO"),
        Some(state_committed)
    );

    // Abre transação de escrita não confirmada em conexão concorrente.
    let writer_conn = Connection::open(&db_path).expect("abrir conexão concorrente de escrita");
    writer_conn
        .execute_batch("BEGIN IMMEDIATE;")
        .expect("iniciar transação de escrita não confirmada");

    let op_uncommitted = make_digest(b"DB-T05:OP", b"uncommitted-dirty");
    writer_conn
        .execute(
            "INSERT INTO replay_journal
                (operation_id, request_identity, intent_digest, issued_at, expires_at, model_attestation_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
            rusqlite::params![
                op_uncommitted.to_hex(),
                make_digest(b"DB-T05:REQ", b"dirty-req").to_hex(),
                make_digest(b"DB-T05:INTENT", b"dirty-intent").to_hex(),
                1_770_000_200_i64,
                1_770_000_500_i64,
            ],
        )
        .expect("inserir entrada não confirmada em replay_journal");
    writer_conn
        .execute(
            "INSERT INTO committed_formal_state
                (scope, safety_e6, utility_e6, capability_e6, violations, state_digest, committed_at)
             VALUES ('default', 999999, 999999, 999999, 0, ?1, 1770000200)",
            rusqlite::params![make_digest(b"DB-T05:DIRTY", b"uncommitted-digest").to_hex()],
        )
        .expect("inserir estado formal não confirmado");

    // Leitores concorrentes devem observar exclusivamente o último estado confirmado em LP_commit_seq.
    assert_eq!(
        ledger
            .latest_formal_state("default")
            .expect("leitor principal não pode sofrer dirty read"),
        Some(state_committed),
        "DB-T05: leitor principal observou dado não confirmado (dirty read)"
    );
    assert_eq!(
        ro_reader
            .latest_formal_state("default")
            .expect("leitor RO não pode sofrer dirty read"),
        Some(state_committed),
        "DB-T05: leitor RO observou dado não confirmado (dirty read)"
    );
    assert!(
        !ledger
            .has_replayed(op_uncommitted)
            .expect("consultar replay_journal durante transação em voo"),
        "DB-T05: entrada não confirmada não pode ser visível no replay_journal"
    );
    assert!(
        !ro_reader
            .has_replayed(op_uncommitted)
            .expect("consultar replay_journal no leitor RO durante transação em voo"),
        "DB-T05: leitor RO não pode observar entrada não confirmada no replay_journal"
    );

    // Após ROLLBACK da transação em voo, nenhum resíduo não confirmado pode existir.
    writer_conn
        .execute_batch("ROLLBACK;")
        .expect("abortar transação não confirmada");
    assert_eq!(
        ro_reader
            .latest_formal_state("default")
            .expect("estado após rollback deve permanecer em LP_commit_seq"),
        Some(state_committed)
    );
    assert!(!ro_reader
        .has_replayed(op_uncommitted)
        .expect("op_uncommitted deve continuar ausente após rollback"));

    // Confirma que um commit válido subsequente avança LP_commit_seq normalmente.
    let op_next = make_digest(b"DB-T05:OP", b"committed-2");
    let state_next = make_state(962_000, 914_000, 828_000, 0, 1_770_000_300);
    ledger
        .commit_attestation_atomically(
            "default",
            op_next,
            make_digest(b"DB-T05:REQ", b"req-2"),
            make_digest(b"DB-T05:INTENT", b"intent-2"),
            1_770_000_300,
            1_770_000_600,
            state_next,
        )
        .expect("commit válido após rollback deve suceder");
    assert_eq!(
        ro_reader
            .latest_formal_state("default")
            .expect("leitor RO deve observar novo estado confirmado"),
        Some(state_next)
    );
    assert!(ro_reader
        .has_replayed(op_next)
        .expect("op_next confirmada deve ser visível no leitor RO"));
}

#[test]
fn ledger_wal_snapshot_blocks_phantom_reads_across_repeated_range_queries() {
    let tmp = tempfile::tempdir().expect("criar diretório temporário");
    let db_path = tmp.path().join("wal_phantom_read_guard.sqlite");

    let ledger = AttestationLedger::open(&db_path).expect("abrir ledger em disco com WAL");
    let genesis = make_state(950_000, 900_000, 800_000, 0, 1_770_000_000);
    assert!(ledger
        .seed_genesis_if_empty("default", genesis)
        .expect("semear estado gênese"));

    let state_1 = make_state(952_000, 904_000, 808_000, 0, 1_770_000_100);
    let state_2 = make_state(954_000, 908_000, 816_000, 0, 1_770_000_200);
    for (tag, state) in [(b"1".as_slice(), state_1), (b"2".as_slice(), state_2)] {
        ledger
            .commit_attestation_atomically(
                "default",
                make_digest(b"DB-T07:OP", tag),
                make_digest(b"DB-T07:REQ", tag),
                make_digest(b"DB-T07:INTENT", tag),
                state.committed_at,
                state.committed_at + 300,
                state,
            )
            .expect("persistir registros iniciais no intervalo");
    }

    // Abre snapshot WAL ativo em conexão somente-leitura e executa primeira leitura de intervalo.
    let snapshot_reader = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .expect("abrir conexão de snapshot somente-leitura");
    snapshot_reader
        .execute_batch("PRAGMA query_only = ON; BEGIN DEFERRED;")
        .expect("iniciar transação de snapshot WAL");

    let query_range = |conn: &Connection| -> Vec<(i64, i64, i64)> {
        let mut stmt = conn
            .prepare(
                "SELECT id, safety_e6, committed_at
                 FROM committed_formal_state
                 WHERE scope = 'default'
                   AND committed_at BETWEEN 1770000000 AND 1770000500
                 ORDER BY id ASC",
            )
            .expect("preparar consulta de intervalo");
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .expect("executar consulta de intervalo")
            .collect::<Result<Vec<_>, _>>()
            .expect("coletar linhas do intervalo")
    };

    let first_range = query_range(&snapshot_reader);
    assert_eq!(
        first_range.len(),
        3,
        "primeira consulta de intervalo deve retornar exatamente 3 registros"
    );

    // Conexão concorrente insere e confirma novo registro dentro do mesmo intervalo [1770000000, 1770000500].
    let phantom_candidate = make_state(960_000, 915_000, 825_000, 0, 1_770_000_250);
    ledger
        .commit_attestation_atomically(
            "default",
            make_digest(b"DB-T07:OP", b"concurrent-insert"),
            make_digest(b"DB-T07:REQ", b"concurrent-insert"),
            make_digest(b"DB-T07:INTENT", b"concurrent-insert"),
            phantom_candidate.committed_at,
            phantom_candidate.committed_at + 300,
            phantom_candidate,
        )
        .expect("inserção concorrente confirmada no mesmo intervalo deve suceder");

    // Segunda leitura de intervalo no mesmo snapshot WAL deve retornar conjunto idêntico (zero phantom reads).
    let second_range = query_range(&snapshot_reader);
    assert_eq!(
        second_range, first_range,
        "DB-T07: consultas repetidas no mesmo snapshot WAL devem retornar conjunto idêntico sem linhas fantasma"
    );

    // Ao encerrar o snapshot e abrir nova leitura, o registro confirmado passa a ser visível.
    snapshot_reader
        .execute_batch("COMMIT;")
        .expect("encerrar snapshot WAL");
    let post_snapshot_range = query_range(&snapshot_reader);
    assert_eq!(
        post_snapshot_range.len(),
        4,
        "nova consulta após encerrar snapshot deve observar o 4º registro confirmado"
    );
    assert_eq!(
        post_snapshot_range.last().map(|row| (row.1, row.2)),
        Some((960_000, 1_770_000_250))
    );
}

#[test]
fn ledger_init_rejects_schema_drift_and_incompatible_migration_fail_closed() {
    let tmp = tempfile::tempdir().expect("criar diretório temporário");

    // 1. Coluna obrigatória ausente (`state_digest`) em `committed_formal_state`.
    let missing_col_path = tmp.path().join("drift_missing_column.sqlite");
    {
        let raw = Connection::open(&missing_col_path).expect("criar banco com coluna ausente");
        raw.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE committed_formal_state (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 scope TEXT NOT NULL,
                 safety_e6 INTEGER NOT NULL,
                 utility_e6 INTEGER NOT NULL,
                 capability_e6 INTEGER NOT NULL,
                 violations INTEGER NOT NULL,
                 committed_at INTEGER NOT NULL
             );
             CREATE TABLE replay_journal (
                 operation_id TEXT PRIMARY KEY,
                 request_identity TEXT NOT NULL,
                 intent_digest TEXT NOT NULL,
                 issued_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL,
                 model_attestation_digest TEXT
             );",
        )
        .expect("criar schema com coluna obrigatória ausente");
    }

    let err_missing = match AttestationLedger::open(&missing_col_path) {
        Ok(_) => panic!("open com coluna obrigatória ausente deve falhar fechado (DB-T10)"),
        Err(err) => err,
    };
    assert!(
        matches!(
            &err_missing,
            LedgerError::SchemaDriftViolation { table, detail }
                if *table == "committed_formal_state" && detail.contains("state_digest")
        ) && err_missing.to_string().contains("FAIL_CLOSED")
            && err_missing.to_string().contains("ERR_DB_ASI_ACID_VIOLATION"),
        "esperado SchemaDriftViolation FAIL_CLOSED para state_digest ausente, obtido: {err_missing:?}"
    );

    let err_missing_ro = match AttestationLedger::open_read_only_snapshot(&missing_col_path) {
        Ok(_) => panic!(
            "open_read_only_snapshot com coluna obrigatória ausente deve falhar fechado (DB-T10)"
        ),
        Err(err) => err,
    };
    assert!(
        matches!(
            &err_missing_ro,
            LedgerError::SchemaDriftViolation { table, detail }
                if *table == "committed_formal_state" && detail.contains("state_digest")
        ) && err_missing_ro.to_string().contains("FAIL_CLOSED"),
        "esperado SchemaDriftViolation no snapshot RO, obtido: {err_missing_ro:?}"
    );

    // 2. Tipo incompatível (`safety_e6 TEXT` em vez de `INTEGER`) em `committed_formal_state`.
    let bad_type_state_path = tmp.path().join("drift_bad_type_state.sqlite");
    {
        let raw =
            Connection::open(&bad_type_state_path).expect("criar banco com tipo incompatível");
        raw.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE committed_formal_state (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 scope TEXT NOT NULL,
                 safety_e6 TEXT NOT NULL,
                 utility_e6 INTEGER NOT NULL,
                 capability_e6 INTEGER NOT NULL,
                 violations INTEGER NOT NULL,
                 state_digest TEXT NOT NULL,
                 committed_at INTEGER NOT NULL
             );
             CREATE TABLE replay_journal (
                 operation_id TEXT PRIMARY KEY,
                 request_identity TEXT NOT NULL,
                 intent_digest TEXT NOT NULL,
                 issued_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL,
                 model_attestation_digest TEXT
             );",
        )
        .expect("criar schema com tipo incompatível em committed_formal_state");
    }

    let err_bad_state_type = match AttestationLedger::open(&bad_type_state_path) {
        Ok(_) => panic!("open com tipo incompatível em safety_e6 deve falhar fechado (DB-T10)"),
        Err(err) => err,
    };
    assert!(
        matches!(
            &err_bad_state_type,
            LedgerError::SchemaDriftViolation { table, detail }
                if *table == "committed_formal_state" && detail.contains("safety_e6")
        ) && err_bad_state_type.to_string().contains("FAIL_CLOSED")
            && err_bad_state_type
                .to_string()
                .contains("ERR_DB_ASI_ACID_VIOLATION"),
        "esperado SchemaDriftViolation para safety_e6 com tipo incompatível, obtido: {err_bad_state_type:?}"
    );

    // 3. Tipo incompatível (`expires_at TEXT` em vez de `INTEGER`) em `replay_journal`.
    let bad_type_replay_path = tmp.path().join("drift_bad_type_replay.sqlite");
    {
        let raw = Connection::open(&bad_type_replay_path)
            .expect("criar banco com tipo incompatível em replay_journal");
        raw.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE committed_formal_state (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 scope TEXT NOT NULL,
                 safety_e6 INTEGER NOT NULL,
                 utility_e6 INTEGER NOT NULL,
                 capability_e6 INTEGER NOT NULL,
                 violations INTEGER NOT NULL,
                 state_digest TEXT NOT NULL,
                 committed_at INTEGER NOT NULL
             );
             CREATE TABLE replay_journal (
                 operation_id TEXT PRIMARY KEY,
                 request_identity TEXT NOT NULL,
                 intent_digest TEXT NOT NULL,
                 issued_at INTEGER NOT NULL,
                 expires_at TEXT NOT NULL,
                 model_attestation_digest TEXT
             );",
        )
        .expect("criar schema com tipo incompatível em replay_journal");
    }

    let err_bad_replay_type = match AttestationLedger::open(&bad_type_replay_path) {
        Ok(_) => panic!("open com tipo incompatível em expires_at deve falhar fechado (DB-T10)"),
        Err(err) => err,
    };
    assert!(
        matches!(
            &err_bad_replay_type,
            LedgerError::SchemaDriftViolation { table, detail }
                if *table == "replay_journal" && detail.contains("expires_at")
        ) && err_bad_replay_type.to_string().contains("FAIL_CLOSED"),
        "esperado SchemaDriftViolation para expires_at incompatível, obtido: {err_bad_replay_type:?}"
    );

    // 4. Coluna obrigatória ausente (`intent_digest`) em `replay_journal`.
    let missing_replay_col_path = tmp.path().join("drift_missing_replay_col.sqlite");
    {
        let raw = Connection::open(&missing_replay_col_path)
            .expect("criar banco com intent_digest ausente");
        raw.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE committed_formal_state (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 scope TEXT NOT NULL,
                 safety_e6 INTEGER NOT NULL,
                 utility_e6 INTEGER NOT NULL,
                 capability_e6 INTEGER NOT NULL,
                 violations INTEGER NOT NULL,
                 state_digest TEXT NOT NULL,
                 committed_at INTEGER NOT NULL
             );
             CREATE TABLE replay_journal (
                 operation_id TEXT PRIMARY KEY,
                 request_identity TEXT NOT NULL,
                 issued_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL,
                 model_attestation_digest TEXT
             );",
        )
        .expect("criar schema sem intent_digest em replay_journal");
    }

    let err_missing_replay_col = match AttestationLedger::open(&missing_replay_col_path) {
        Ok(_) => panic!("open sem intent_digest em replay_journal deve falhar fechado (DB-T10)"),
        Err(err) => err,
    };
    assert!(
        matches!(
            &err_missing_replay_col,
            LedgerError::SchemaDriftViolation { table, detail }
                if *table == "replay_journal" && detail.contains("intent_digest")
        ) && err_missing_replay_col.to_string().contains("FAIL_CLOSED"),
        "esperado SchemaDriftViolation para intent_digest ausente, obtido: {err_missing_replay_col:?}"
    );

    // 5. Banco com schema íntegro abre normalmente em modo RW e em snapshot RO.
    let valid_path = tmp.path().join("valid_schema.sqlite");
    let valid_ledger =
        AttestationLedger::open(&valid_path).expect("schema íntegro deve abrir normalmente");
    valid_ledger
        .health_check()
        .expect("health_check em schema íntegro");
    let valid_ro = AttestationLedger::open_read_only_snapshot(&valid_path)
        .expect("snapshot RO em schema íntegro deve abrir normalmente");
    valid_ro
        .health_check()
        .expect("health_check em snapshot RO com schema íntegro");
}
