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
