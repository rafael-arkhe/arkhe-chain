"""Testes da tríade alternativa (LAB-06 + LAB-11 + LAB-02) e fluxo E2E MVP F5."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from usf_mvp.contracts import ComponentLifecycleState, UsfError
from usf_mvp.labs.lab02_database import WalCorruptionError, WalDatabase
from usf_mvp.labs.lab06_compiler import CompilationError, Lab06Compiler
from usf_mvp.labs.lab11_cpu_emulator import CpuTrap, Lab11CpuEmulator
from usf_mvp.mvp_runner import run_mvp_f5_triad


def test_lab06_compiler_deterministic_and_lab11_little_endian_registers() -> None:
    """LAB-06 + LAB-11: compilação determinística, registradores 32-bit e endianness LE."""
    source = """
    let magic = 0x12345678;
    let delta = 16;
    let total = magic + delta;
    store [0] = magic;
    store [4] = total;
    let loaded = load [0];
    out loaded;
    out total;
    halt;
    """
    compiler = Lab06Compiler()
    bytecode_a = compiler.compile_source(source)
    bytecode_b = compiler.compile_source(source)
    assert bytecode_a == bytecode_b
    assert bytecode_a[:4] == b"USF1"

    cpu = Lab11CpuEmulator()
    trace = cpu.execute(bytecode_a, max_cycles=200, memory_bytes=256)
    assert trace.halted is True
    assert trace.trap is None
    assert trace.endianness == "little"
    assert trace.outputs == [0x12345678, 0x12345678 + 16]

    # Verifica endianness little-endian byte a byte na RAM: 0x12345678 -> 78 56 34 12
    raw_word_0 = trace.memory_snapshot[0:4]
    assert raw_word_0 == bytes([0x78, 0x56, 0x34, 0x12])
    assert struct.unpack("<I", raw_word_0)[0] == 0x12345678


def test_lab11_cpu_traps_on_unaligned_access_div_zero_and_cycle_quota() -> None:
    """LAB-11: traps determinísticos para desalinhamento, divisão por zero e estouro de quota."""
    compiler = Lab06Compiler()
    cpu = Lab11CpuEmulator()

    # Desalinhamento de 4 bytes em STORE32
    unaligned_prog = compiler.compile_source("let a = 1; store [2] = a; halt;")
    trace_unaligned = cpu.execute(unaligned_prog, max_cycles=100, memory_bytes=128)
    assert trace_unaligned.trap == CpuTrap.MEM_ALIGNMENT_FAULT

    # Divisão por zero
    div_zero_prog = compiler.compile_source("let a = 10; let b = 0; let c = a / b; halt;")
    trace_div_zero = cpu.execute(div_zero_prog, max_cycles=100, memory_bytes=128)
    assert trace_div_zero.trap == CpuTrap.DIV_BY_ZERO

    # Loop infinito contido por orçamento de ciclos
    loop_prog = compiler.compile_source(
        """
        let x = 1;
        while x < 10000 {
            let x = x + 1;
        }
        halt;
        """
    )
    trace_quota = cpu.execute(loop_prog, max_cycles=25, memory_bytes=128)
    assert trace_quota.trap == CpuTrap.CYCLE_QUOTA_EXCEEDED
    assert trace_quota.halted is False
    assert trace_quota.cycles == 25


def test_lab06_rejects_undefined_variable_and_syntax_error() -> None:
    """LAB-06: falha fechada para variável não declarada ou sintaxe inválida."""
    compiler = Lab06Compiler()
    with pytest.raises(CompilationError):
        compiler.compile_source("let x = y + 1; halt;")
    with pytest.raises(CompilationError):
        compiler.compile_source("let = 42;")


def test_lab02_wal_durability_crash_recovery_torn_tail_and_corruption(tmp_path: Path) -> None:
    """LAB-02: Committed => Recoverable, descarte de não-confirmadas, torn tail e detecção de corrupção."""
    db_dir = tmp_path / "lab02_db"

    # 1. Transação confirmada (fsync) + transação não confirmada (simula crash antes do COMMIT)
    db = WalDatabase(db_dir)
    tx1 = db.begin()
    db.put(tx1, "prog:digest", b"sha256:abc123")
    db.put(tx1, "cpu:r0", struct.pack("<I", 0x12345678))
    commit_lsn = db.commit(tx1)
    assert commit_lsn >= 3

    tx2 = db.begin()
    db.put(tx2, "uncommitted:key", b"must-not-survive")
    # Simula crash sem chamar commit(tx2)
    db.simulate_crash_close()

    # 2. Simula torn tail write (bytes parciais de um frame interrompido no fim do WAL)
    wal_path = db_dir / "database.wal"
    with wal_path.open("ab") as f:
        f.write(b"UWAL\x09\x00\x00")  # cabeçalho truncado

    # 3. Reabertura com crash recovery
    recovered_db = WalDatabase(db_dir)
    assert recovered_db.recovery_stats.replayed_commits == 1
    assert recovered_db.recovery_stats.discarded_uncommitted == 1
    assert recovered_db.recovery_stats.truncated_torn_tail is True
    assert recovered_db.get("prog:digest") == b"sha256:abc123"
    assert recovered_db.get("cpu:r0") == struct.pack("<I", 0x12345678)
    assert recovered_db.get("uncommitted:key") is None

    # 4. Checkpoint atômico e persistência pós-checkpoint
    ckpt_lsn = recovered_db.checkpoint()
    assert ckpt_lsn >= commit_lsn
    recovered_db.put_committed("post:ckpt", b"ok")
    recovered_db.close()

    reopened = WalDatabase(db_dir)
    assert reopened.get("prog:digest") == b"sha256:abc123"
    assert reopened.get("post:ckpt") == b"ok"
    reopened.close()

    # 5. Corrupção no meio do WAL (não-tail) deve falhar fechado com WalCorruptionError
    db2_dir = tmp_path / "lab02_corrupt"
    db2 = WalDatabase(db2_dir)
    db2.put_committed("k1", b"v1")
    db2.put_committed("k2", b"v2")
    db2.close()

    wal2 = db2_dir / "database.wal"
    data = bytearray(wal2.read_bytes())
    data[10] ^= 0xFF  # adultera byte do primeiro registro (meio do log)
    wal2.write_bytes(bytes(data))

    with pytest.raises(WalCorruptionError):
        WalDatabase(db2_dir)


def test_mvp_f5_end_to_end_triad_pipeline(tmp_path: Path) -> None:
    """AC-15: fluxo ponta a ponta F1–F5 conectando LAB-06 -> LAB-11 -> LAB-02."""
    report = run_mvp_f5_triad(tmp_path / "usf_e2e")
    assert report["status"] == "PASS"
    assert report["triad"] == ["LAB-06", "LAB-11", "LAB-02"]
    assert report["compiler"]["artifact_digest"].startswith("sha256:")
    assert report["emulator"]["halted"] is True
    assert report["emulator"]["endianness"] == "little"
    assert report["emulator"]["outputs"] == [0x12345678, 42]
    assert report["database"]["recovered_after_crash"] is True
    assert report["database"]["persisted_artifact_digest"] == report["compiler"]["artifact_digest"]
    assert report["lifecycle"]["final_state"] == ComponentLifecycleState.VERIFIED.value
    assert report["event_ledger"]["chain_valid"] is True
    assert report["evidence"]["verified"] is True


def test_usf_p7_repository_snapshot_is_deterministic_and_preserves_normative_gates() -> None:
    """Ponte USF P7 conecta schemas/usf, canon_v1_rc4 e architecture-registry.toml sem autorizar freeze."""
    from usf_mvp.mvp_runner import build_usf_p7_repository_snapshot

    snap_a = build_usf_p7_repository_snapshot()
    snap_b = build_usf_p7_repository_snapshot()
    assert snap_a.snapshot_digest == snap_b.snapshot_digest
    assert snap_a.snapshot_digest.startswith("sha256:")
    assert snap_a.ui_authority == "Sem autoridade de segurança"
    assert snap_a.authority_engine == "USF-FND-003"
    assert snap_a.freeze_gate == "NOT_AUTHORIZED"
    assert snap_a.original_rc4_source_127ed848 == "NOT_RECOVERED"
    assert snap_a.canonical_labs_count == 25
    assert snap_a.schema_registry.all_digests_verified is True
    assert snap_a.schema_registry.contract_schema_count == 9
    assert snap_a.rc4_canon.reconstructed_proto_matches_expected is True
    assert snap_a.rc4_canon.message_count > 0
    assert snap_a.rc4_canon.enum_count > 0
    crate_names = {c["crate_name"] for c in snap_a.architecture_registry_crates}
    assert "usf-contracts" in crate_names
    assert "arkhe-usf" in crate_names


@pytest.mark.parametrize(
    ("case_id", "raw_snapshot_json"),
    [
        ("duplicate_key", '{"base_lsn": 1, "base_lsn": 2, "state": {}}'),
        (
            "duplicate_state_key",
            '{"base_lsn": 1, "state": {"k": "djE=", "k": "djI="}}',
        ),
        (
            "nfc_key_collision",
            '{"base_lsn": 1, "state": {"caf\\u00e9": "djE=", "cafe\\u0301": "djI="}}',
        ),
        ("nan_constant", '{"base_lsn": 1, "state": {}, "metric": NaN}'),
        ("infinity_constant", '{"base_lsn": 1, "state": {}, "metric": Infinity}'),
        ("lone_surrogate", '{"base_lsn": 1, "state": {}, "label": "\\ud800"}'),
    ],
)
def test_lab02_snapshot_rejects_non_strict_json_f01(
    tmp_path: Path,
    case_id: str,
    raw_snapshot_json: str,
) -> None:
    """F0.1: `WalDatabase._load_snapshot` falha fechado com `UsfError` em JSON não estrito."""
    db_dir = tmp_path / f"lab02_f01_{case_id}"
    db_dir.mkdir(parents=True)
    (db_dir / "snapshot.json").write_text(raw_snapshot_json, encoding="utf-8")

    with pytest.raises(UsfError):
        WalDatabase(db_dir)


def test_lab02_snapshot_rejects_duplicate_base_lsn_and_non_finite_json(tmp_path: Path) -> None:
    """LAB-02: snapshot.json com chave duplicada (base_lsn) ou NaN/Infinity deve falhar fechado."""
    dup_dir = tmp_path / "lab02_dup_snapshot"
    dup_dir.mkdir()
    (dup_dir / "snapshot.json").write_text(
        '{"base_lsn": 999, "base_lsn": 1, "state": {}}',
        encoding="utf-8",
    )
    with pytest.raises((UsfError, ValueError)):
        WalDatabase(dup_dir)

    for bad_num in ("NaN", "Infinity", "-Infinity"):
        nan_dir = tmp_path / f"lab02_nan_snapshot_{bad_num}"
        nan_dir.mkdir()
        (nan_dir / "snapshot.json").write_text(
            f'{{"base_lsn": 1, "metric": {bad_num}, "state": {{}}}}',
            encoding="utf-8",
        )
        with pytest.raises((UsfError, ValueError)):
            WalDatabase(nan_dir)
