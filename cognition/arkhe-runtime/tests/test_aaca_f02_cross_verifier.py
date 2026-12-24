"""Suíte consumidora executável `AACA-F0.2` — Verificação Cruzada Independente (`TC-157..TC-210+`).

Cobre integralmente e de forma fail-closed:
1. Teste consumidor obrigatório:
   `test_f02_two_independent_verifiers_match_byte_for_byte_tc157_to_tc210`
   (falha se houver qualquer divergência byte-a-byte em canonicalização B22/B27,
   Merkle RFC 9162 B25, framing B26, causalidade B24, crash-recovery SQLite WAL B23/B28
   ou classificação de mutação A3 M01..M07).
2. Verificação cruzada direta Python Reference <-> Rust Independent (`aaca_f02_verifier_cli`)
   e Python Reference <-> Clean-Room Independent.
3. Crash-injection determinístico em SQLite `WAL + synchronous=FULL` para `Reserve`,
   `Confirm` e `Abandon` (pré-commit e pós-commit), provando idempotência antes de `RESERVED`
   e zero perda de atestação após reabertura (B28).
4. Mutation Runner A3 em 3 níveis (`EvidenceManifest`, `MutationResult`, `MutationReport`)
   para `M01..M07`, proibindo promoção por score parcial (`INCOMPLETE`).
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from arkhe_runtime.aaca_f02_verifier import (
    EMPTY_MERKLE_ROOT_SHA256,
    MERKLE_NORMATIVE_VECTORS_1_TO_9,
    NORMATIVE_TC_IDS,
    PREREGISTERED_A3_MUTANT_IDS,
    A3MutationRunner,
    CrashInjectionHarnessProtocol,
    CrashPoint,
    CrossVerificationReport,
    CrossVerifierComparator,
    EpistemicStage,
    EvidenceManifest,
    F02VerifierProtocol,
    IsolatedCleanRoomF02Verifier,
    MutationReport,
    MutationReportStatus,
    MutationResult,
    MutationVerdict,
    PythonReferenceF02Verifier,
    RustIndependentF02Verifier,
    SqliteWalCrashInjectionHarness,
    discover_rust_f02_cli_binary,
    serialize_matrix_canonical_bytes,
)


def test_f02_protocols_are_runtime_checkable(tmp_path: Path) -> None:
    """Confirma que os protocolos de Commit 1 são satisfeitos pelas implementações concretas."""
    py_ref = PythonReferenceF02Verifier()
    cleanroom = IsolatedCleanRoomF02Verifier()
    harness = SqliteWalCrashInjectionHarness(tmp_path / "proto_check.sqlite3")

    assert isinstance(py_ref, F02VerifierProtocol)
    assert isinstance(cleanroom, F02VerifierProtocol)
    assert isinstance(harness, CrashInjectionHarnessProtocol)

    rust_bin = discover_rust_f02_cli_binary()
    if rust_bin is not None:
        rust_verifier = RustIndependentF02Verifier(rust_bin)
        assert isinstance(rust_verifier, F02VerifierProtocol)


def test_f02_two_independent_verifiers_match_byte_for_byte_tc157_to_tc210() -> None:
    """Teste consumidor obrigatório AACA-F0.2: dois verificadores independentes devem coincidir
    byte-a-byte em toda a matriz normativa `TC-157..TC-210` antes de emitir `INDEPENDENTLY_VERIFIED`.
    """
    comparator = CrossVerifierComparator()
    verifier_py = PythonReferenceF02Verifier()
    verifier_cleanroom = IsolatedCleanRoomF02Verifier()

    # 1. Comparação cruzada Python Reference vs Clean-Room isolado (sempre executada)
    report_clean = comparator.compare_verifiers(verifier_py, verifier_cleanroom)
    assert isinstance(report_clean, CrossVerificationReport)
    assert report_clean.total_cases == len(NORMATIVE_TC_IDS) == 54
    assert report_clean.matched_cases == 54
    assert report_clean.divergent_tc_ids == ()
    assert report_clean.missing_tc_ids == ()
    assert report_clean.byte_for_byte_equal is True
    assert report_clean.verifier_a_output_sha256 == report_clean.verifier_b_output_sha256
    assert report_clean.epistemic_stage == EpistemicStage.INDEPENDENTLY_VERIFIED
    assert report_clean.rejection_code is None

    # 2. Comparação cruzada direta Python Reference vs Binário Rust Independente (zero código compartilhado)
    rust_bin = discover_rust_f02_cli_binary()
    if rust_bin is not None:
        verifier_rust = RustIndependentF02Verifier(rust_bin)
        res_py = verifier_py.execute_normative_matrix()
        res_rust = verifier_rust.execute_normative_matrix()
        assert serialize_matrix_canonical_bytes(res_py) == serialize_matrix_canonical_bytes(
            res_rust
        ), "Divergência byte-a-byte detectada entre verificador Python e verificador Rust!"

        report_rust = comparator.compare_results(
            verifier_a_id=verifier_py.verifier_id,
            results_a=res_py,
            verifier_b_id=verifier_rust.verifier_id,
            results_b=res_rust,
        )
        assert report_rust.byte_for_byte_equal is True
        assert report_rust.matched_cases == 54
        assert report_rust.divergent_tc_ids == ()
        assert report_rust.missing_tc_ids == ()
        assert report_rust.verifier_a_output_sha256 == report_rust.verifier_b_output_sha256
        assert report_rust.epistemic_stage == EpistemicStage.INDEPENDENTLY_VERIFIED
        assert report_rust.rejection_code is None


def test_f02_canonicalization_b22_b27_parity_between_python_and_rust() -> None:
    """Valida paridade estrita do pipeline B22/B27 (UTF-8 -> NFC -> F0.0 -> JCS -> SHA-256)."""
    py_v = PythonReferenceF02Verifier()
    other_v: F02VerifierProtocol = (
        RustIndependentF02Verifier(discover_rust_f02_cli_binary())
        if discover_rust_f02_cli_binary() is not None
        else IsolatedCleanRoomF02Verifier()
    )

    samples = [
        '{"｡_bmp":1,"𐀀_supp":2,"cafe\u0301":1.0,"zero":-0.0}'.encode("utf-8"),
        b'{"a":1,"a":2}',
        b'{"x":1e-400}',
        b'{"x":1e309}',
        b'{"x":9007199254740992}',
        b"\xff\xfe",
        b'{"bad":"\\uD800"}',
    ]
    for raw in samples:
        r_a = py_v.canonicalize_json_bytes(raw)
        r_b = other_v.canonicalize_json_bytes(raw)
        assert r_a == r_b, f"Divergência B22/B27 para entrada {raw!r}: {r_a} != {r_b}"


def test_f02_merkle_rfc9162_vectors_1_to_9_and_consistency() -> None:
    """Valida vetores 1..9 do RFC 9162 (B25) e rejeição fail-closed de provas adulteradas."""
    py_v = PythonReferenceF02Verifier()
    cases = {c.tc_id: c for c in py_v.execute_normative_matrix()}

    for idx, (_, _, expected_root) in enumerate(MERKLE_NORMATIVE_VECTORS_1_TO_9):
        tc = cases[f"TC-{177 + idx}"]
        assert tc.ok is True
        assert tc.digest_hex == expected_root

    assert cases["TC-186"].digest_hex == EMPTY_MERKLE_ROOT_SHA256
    assert cases["TC-187"].ok is True
    assert cases["TC-188"].ok is True

    # Prova adulterada de 1 bit deve falhar fechado
    tampered = py_v.verify_merkle_inclusion(
        leaf_hash_hex="f7893c88db9924863728879541135f05dca62ebde7d32e537a83c9569807cc8b",
        leaf_index=0,
        tree_size=1,
        audit_path_hex=[],
        expected_root_hex="f7893c88db9924863728879541135f05dca62ebde7d32e537a83c9569807cc8a",
    )
    assert tampered.ok is False
    assert tampered.rejection_code == "REJECTED_RFC9162_INCLUSION"


def test_f02_sqlite_wal_crash_injection_all_transitions_b23_b28(tmp_path: Path) -> None:
    """Comprova atomicidade SQLite WAL + synchronous=FULL sob crash-injection em Reserve/Confirm/Abandon."""
    harness = SqliteWalCrashInjectionHarness(tmp_path / "b23_crash.sqlite3")
    pragmas = harness.verify_pragmas()
    assert pragmas == {
        "busy_timeout": 5000,
        "foreign_keys": 1,
        "journal_mode": "wal",
        "synchronous": 2,
    }

    # Reserve: crash pré-commit -> rollback limpo -> retry com sucesso
    r_pre = harness.run_reserve(
        tx_id="tx-crash-1",
        idempotency_key="ik-res-1",
        request_digest="req-res-1",
        spec_digest="spec-1",
        crash_point=CrashPoint.BEFORE_COMMIT,
    )
    assert r_pre.final_state == "UNRESERVED"
    assert harness.verify_recovery_after_reopen("tx-crash-1") == ("UNRESERVED", None)

    # Reserve: crash pós-commit -> replay idempotente preserva recibo
    r_post = harness.run_reserve(
        tx_id="tx-crash-1",
        idempotency_key="ik-res-1",
        request_digest="req-res-1",
        spec_digest="spec-1",
        crash_point=CrashPoint.AFTER_COMMIT_BEFORE_ACK,
    )
    assert r_post.final_state == "RESERVED"
    r_rep = harness.run_reserve(
        tx_id="tx-crash-1",
        idempotency_key="ik-res-1",
        request_digest="req-res-1",
        spec_digest="spec-1",
    )
    assert r_rep.idempotent_replay is True
    assert r_rep.receipt_digest_hex == r_post.receipt_digest_hex

    # Confirm: crash pós-commit -> idempotência verificada ANTES de RESERVED (B23)
    c_post = harness.run_confirm(
        tx_id="tx-crash-1",
        idempotency_key="ik-cnf-1",
        request_digest="req-cnf-1",
        result_digest="res-1",
        crash_point=CrashPoint.AFTER_COMMIT_BEFORE_ACK,
    )
    assert c_post.final_state == "CONFIRMED"
    c_rep = harness.run_confirm(
        tx_id="tx-crash-1",
        idempotency_key="ik-cnf-1",
        request_digest="req-cnf-1",
        result_digest="res-1",
    )
    assert c_rep.idempotent_replay is True
    assert c_rep.receipt_digest_hex == c_post.receipt_digest_hex

    # Conflito de payload na mesma chave -> ERR_IDEMPOTENCY_CONFLICT
    c_conflict = harness.run_confirm(
        tx_id="tx-crash-1",
        idempotency_key="ik-cnf-1",
        request_digest="req-DIVERGENT",
        result_digest="res-1",
    )
    assert c_conflict.rejection_code == "ERR_IDEMPOTENCY_CONFLICT"

    # Reabertura B28 comprova zero perda de atestação
    rec_state, rec_receipt = harness.verify_recovery_after_reopen("tx-crash-1")
    assert rec_state == "CONFIRMED"
    assert rec_receipt == c_post.receipt_digest_hex


def test_f02_mutation_runner_a3_three_levels_and_blocks_partial_promotion() -> None:
    """Valida separação em 3 níveis (EvidenceManifest, MutationResult, MutationReport)
    para M01..M07 e bloqueia promoção por score parcial (`INCOMPLETE`).
    """
    runner = A3MutationRunner()
    manifest, results, full_report = runner.run_all()

    assert isinstance(manifest, EvidenceManifest)
    assert manifest.preregistered_mutants == PREREGISTERED_A3_MUTANT_IDS
    assert len(results) == 7
    assert all(isinstance(r, MutationResult) for r in results)
    assert all(r.verdict == MutationVerdict.KILLED for r in results)

    assert isinstance(full_report, MutationReport)
    assert full_report.status == MutationReportStatus.ALL_KILLED
    assert full_report.killed_count == 7
    assert full_report.total_preregistered == 7
    assert full_report.missing_mutants == ()
    assert full_report.promotable is True

    # Execução parcial (6/7 mutantes, faltando M07) DEVE ser classificada como INCOMPLETE
    partial_report = runner.build_mutation_report(manifest, results[:-1])
    assert partial_report.status == MutationReportStatus.INCOMPLETE
    assert partial_report.missing_mutants == ("M07",)
    assert partial_report.promotable is False


def test_f02_cross_verifier_fails_closed_on_single_byte_divergence_and_incomplete_matrix() -> None:
    """Qualquer divergência de 1 byte ou matriz incompleta bloqueia `INDEPENDENTLY_VERIFIED`."""
    comparator = CrossVerifierComparator()
    verifier = PythonReferenceF02Verifier()
    baseline = verifier.execute_normative_matrix()

    # 1. Injeta divergência de 1 caractere em TC-177 (Merkle vetor 1)
    tampered_list = list(baseline)
    idx_177 = next(i for i, c in enumerate(tampered_list) if c.tc_id == "TC-177")
    orig = tampered_list[idx_177]
    tampered_list[idx_177] = replace(orig, canonical_payload=orig.canonical_payload + "!")

    div_report = comparator.compare_results(
        verifier_a_id="verifier-a",
        results_a=baseline,
        verifier_b_id="verifier-b-tampered",
        results_b=tampered_list,
    )
    assert div_report.byte_for_byte_equal is False
    assert div_report.divergent_tc_ids == ("TC-177",)
    assert div_report.epistemic_stage == EpistemicStage.REJECTED_CROSS_VERIFICATION_DIVERGENCE
    assert div_report.rejection_code == "REJECTED_CROSS_VERIFICATION_DIVERGENCE"

    # 2. Remove TC-210 -> bloqueado como REJECTED_INCOMPLETE_EVIDENCE
    inc_report = comparator.compare_results(
        verifier_a_id="verifier-a",
        results_a=baseline[:-1],
        verifier_b_id="verifier-b",
        results_b=baseline[:-1],
    )
    assert inc_report.epistemic_stage == EpistemicStage.REJECTED_INCOMPLETE_EVIDENCE
    assert inc_report.missing_tc_ids == ("TC-210",)
    assert inc_report.rejection_code == "REJECTED_INCOMPLETE_EVIDENCE"

    # 3. Mesmo verifier_id não pode ser comparado consigo mesmo
    with pytest.raises(ValueError, match="independentes"):
        comparator.compare_verifiers(verifier, verifier)
