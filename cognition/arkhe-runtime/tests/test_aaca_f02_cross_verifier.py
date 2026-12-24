"""Suíte consumidora fail-closed do verificador cruzado independente AACA-F0.2 (`TC-157..TC-210`)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime.aaca_f02_verifier import (
    PREREGISTERED_A3_MUTANTS,
    A3MutationRunner,
    AacaF02Error,
    CrashInjectionHarnessProtocol,
    CrashInjectionPoint,
    CrossVerificationReport,
    CrossVerifier,
    F02EpistemicStatus,
    F02VerificationBatchReport,
    F02VerifierProtocol,
    MutantStatus,
    PythonReferenceF02Verifier,
    RustIndependentF02Verifier,
    SqliteWalCrashInjectionHarness,
    build_normative_matrix_tc157_to_tc210,
)


class _TamperedSecondaryVerifier:
    """Verificador secundário adulterado em um único caso para provar detecção fail-closed."""

    def __init__(self, inner: F02VerifierProtocol, target_case_id: str) -> None:
        self._inner = inner
        self._target_case_id = target_case_id

    @property
    def verifier_id(self) -> str:
        return "tampered-secondary-verifier"

    @property
    def implementation_language(self) -> str:
        return "rust-tampered"

    def verify_batch(self, cases: Sequence[Mapping[str, Any]]) -> F02VerificationBatchReport:
        report = self._inner.verify_batch(cases)
        mutated = []
        for outcome in report.outcomes:
            if outcome.case_id == self._target_case_id:
                mutated.append(
                    type(outcome)(
                        case_id=outcome.case_id,
                        category=outcome.category,
                        ok=not outcome.ok,
                        verdict="TAMPERED",
                        digest_hex=outcome.digest_hex,
                        canonical_output=outcome.canonical_output,
                        error_code="ERR_TAMPERED",
                    )
                )
            else:
                mutated.append(outcome)
        tampered_bytes = report.canonical_report_bytes + b" "
        return F02VerificationBatchReport(
            verifier_id=self.verifier_id,
            implementation_language=self.implementation_language,
            total_cases=report.total_cases,
            outcomes=tuple(mutated),
            canonical_report_bytes=tampered_bytes,
            report_sha256="0" * 64,
        )


def test_f02_two_independent_verifiers_match_byte_for_byte_tc157_to_tc210(
    tmp_path: Path,
) -> None:
    """Teste consumidor obrigatório que falha se qualquer divergência ocorrer entre Python e Rust em TC-157..TC-210."""
    cases = build_normative_matrix_tc157_to_tc210()
    case_ids = [c["case_id"] for c in cases]
    assert case_ids[0] == "TC-157"
    assert case_ids[-1] == "TC-210"
    assert len(cases) == 54

    python_verifier = PythonReferenceF02Verifier()
    rust_verifier = RustIndependentF02Verifier()
    assert isinstance(python_verifier, F02VerifierProtocol)
    assert isinstance(rust_verifier, F02VerifierProtocol)
    assert python_verifier.implementation_language == "python"
    assert rust_verifier.implementation_language == "rust"

    py_report = python_verifier.verify_batch(cases)
    rs_report = rust_verifier.verify_batch(cases)

    # Equivalência estrita byte-a-byte entre Python e Rust
    assert py_report.canonical_report_bytes == rs_report.canonical_report_bytes
    assert py_report.report_sha256 == rs_report.report_sha256

    cross_report = CrossVerifier(python_verifier, rust_verifier).compare(cases)
    assert isinstance(cross_report, CrossVerificationReport)
    assert cross_report.all_matched is True
    assert cross_report.mismatched_case_ids == ()
    assert cross_report.total_cases == 54
    assert cross_report.epistemic_state is F02EpistemicStatus.INDEPENDENTLY_VERIFIED

    # Validação de resultados esperados nos blocos críticos
    by_id = {o.case_id: o for o in py_report.outcomes}
    assert by_id["TC-157"].error_code == "ERR_B22_P01_INVALID_UTF8"
    assert by_id["TC-159"].ok and by_id["TC-159"].canonical_output == '{"café":"á"}'
    assert by_id["TC-160"].error_code == "ERR_B22_P03_DUPLICATE_KEY"
    assert by_id["TC-166"].ok and by_id["TC-166"].canonical_output == '{"a":0,"b":0,"c":1}'
    assert by_id["TC-167"].error_code == "ERR_B22_P08_UNSAFE_INTEGER"
    assert by_id["TC-172"].ok
    assert by_id["TC-173"].ok
    assert by_id["TC-174"].error_code == "ERR_F00_SCHEMA_VIOLATION"
    for tc_num in range(175, 185):
        assert by_id[f"TC-{tc_num}"].ok is True
    assert by_id["TC-185"].error_code == "ERR_B25_ROOT_MISMATCH"
    assert by_id["TC-186"].error_code == "ERR_B25_EXTRA_PATH_NODES"
    assert by_id["TC-187"].ok is True
    assert by_id["TC-188"].error_code == "ERR_B25_CONSISTENCY_FAILED"
    assert by_id["TC-189"].error_code == "ERR_B23_PRAGMA_VIOLATION"
    assert by_id["TC-190"].ok is True
    assert by_id["TC-191"].ok is True
    assert by_id["TC-192"].error_code == "ERR_IDEMPOTENCY_CONFLICT"
    assert by_id["TC-193"].error_code == "ERR_INVALID_STATE_TRANSITION"
    assert by_id["TC-194"].error_code == "ERR_CAUSE_RESOLUTION_ORDER"
    assert by_id["TC-196"].ok is True
    assert by_id["TC-197"].ok is True
    assert by_id["TC-198"].ok is True
    assert by_id["TC-206"].ok is True and by_id["TC-206"].verdict == "VERIFIED"
    assert by_id["TC-207"].ok is False and by_id["TC-207"].verdict == "INCOMPLETE"
    assert by_id["TC-208"].ok is False and by_id["TC-208"].verdict == "FAILED"
    assert by_id["TC-209"].error_code == "ERR_A3_MANIFEST_DIGEST_MISMATCH"
    assert by_id["TC-210"].error_code == "ERR_A3_UNREGISTERED_MUTANT"

    # Validação real em disco com SQLite WAL + synchronous=FULL (B23/B28)
    harness = SqliteWalCrashInjectionHarness(tmp_path / "aaca_f02_wal.sqlite3")
    try:
        assert isinstance(harness, CrashInjectionHarnessProtocol)
        pragmas = harness.verify_pragmas_fail_closed()
        assert pragmas == {"journal_mode": "wal", "synchronous": 2, "foreign_keys": 1}

        d_req = "11" * 32
        d_pay = "33" * 32

        # 1. Reserve: PRE_COMMIT crash -> rollback limpo -> retry -> sucesso
        crashed_res = harness.execute_transition(
            tx_id="tx-wal-1",
            operation="RESERVE",
            idempotency_key="k-res-1",
            request_digest=d_req,
            payload_digest=d_pay,
            injection_point=CrashInjectionPoint.PRE_COMMIT,
        )
        assert crashed_res.error_code == "CRASH_INJECTED_PRE_COMMIT"
        assert crashed_res.final_state_q == "UNRESERVED"

        ok_res = harness.reopen_and_replay(
            tx_id="tx-wal-1",
            operation="RESERVE",
            idempotency_key="k-res-1",
            request_digest=d_req,
            payload_digest=d_pay,
        )
        assert ok_res.error_code is None
        assert ok_res.final_state_q == "RESERVED"
        assert ok_res.receipt_digest is not None

        # 2. Confirm: POST_COMMIT_PRE_RESPONSE crash -> reabertura WAL -> replay idempotente sem perda
        crashed_conf = harness.execute_transition(
            tx_id="tx-wal-1",
            operation="CONFIRM",
            idempotency_key="k-conf-1",
            request_digest=d_req,
            payload_digest=d_pay,
            injection_point=CrashInjectionPoint.POST_COMMIT_PRE_RESPONSE,
        )
        assert crashed_conf.committed_before_crash is True
        assert crashed_conf.error_code == "CRASH_INJECTED_POST_COMMIT_PRE_RESPONSE"

        replayed_conf = harness.reopen_and_replay(
            tx_id="tx-wal-1",
            operation="CONFIRM",
            idempotency_key="k-conf-1",
            request_digest=d_req,
            payload_digest=d_pay,
        )
        assert replayed_conf.error_code is None
        assert replayed_conf.idempotent_replay is True
        assert replayed_conf.final_state_q == "CONFIRMED"
        assert replayed_conf.receipt_digest is not None

        # 3. Conflito de idempotência após CONFIRMED falha fechado
        conflict = harness.execute_transition(
            tx_id="tx-wal-1",
            operation="CONFIRM",
            idempotency_key="k-conf-1",
            request_digest="22" * 32,
            payload_digest=d_pay,
        )
        assert conflict.error_code == "ERR_IDEMPOTENCY_CONFLICT"

        # 4. Abandon: MID_TX_ROLLBACK -> rollback limpo -> POST_COMMIT_PRE_RESPONSE -> replay idempotente
        res2 = harness.execute_transition(
            tx_id="tx-wal-2",
            operation="RESERVE",
            idempotency_key="k-res-2",
            request_digest=d_req,
            payload_digest=d_pay,
        )
        assert res2.final_state_q == "RESERVED"

        mid_ab = harness.execute_transition(
            tx_id="tx-wal-2",
            operation="ABANDON",
            idempotency_key="k-ab-2",
            request_digest=d_req,
            payload_digest=d_pay,
            injection_point=CrashInjectionPoint.MID_TX_ROLLBACK,
        )
        assert mid_ab.error_code == "CRASH_INJECTED_MID_TX_ROLLBACK"
        assert mid_ab.final_state_q == "RESERVED"

        post_ab = harness.execute_transition(
            tx_id="tx-wal-2",
            operation="ABANDON",
            idempotency_key="k-ab-2",
            request_digest=d_req,
            payload_digest=d_pay,
            injection_point=CrashInjectionPoint.POST_COMMIT_PRE_RESPONSE,
        )
        assert post_ab.committed_before_crash is True

        replay_ab = harness.reopen_and_replay(
            tx_id="tx-wal-2",
            operation="ABANDON",
            idempotency_key="k-ab-2",
            request_digest=d_req,
            payload_digest=d_pay,
        )
        assert replay_ab.error_code is None
        assert replay_ab.idempotent_replay is True
        assert replay_ab.final_state_q == "ABANDONED"
        assert replay_ab.receipt_digest is not None
    finally:
        harness.close()


def test_f02_cross_verifier_fails_closed_on_single_case_divergence() -> None:
    """Qualquer divergência em um único caso impede emissão de INDEPENDENTLY_VERIFIED."""
    cases = build_normative_matrix_tc157_to_tc210()
    python_verifier = PythonReferenceF02Verifier()
    tampered = _TamperedSecondaryVerifier(python_verifier, target_case_id="TC-184")
    report = CrossVerifier(python_verifier, tampered).compare(cases)
    assert report.all_matched is False
    assert report.mismatched_case_ids == ("TC-184",)
    assert report.epistemic_state is F02EpistemicStatus.DIVERGENT


def test_f02_cross_verifier_rejects_same_verifier_identity() -> None:
    """Impede autoverificação usando a mesma identidade de verificador."""
    python_verifier = PythonReferenceF02Verifier()
    with pytest.raises(AacaF02Error) as exc_info:
        CrossVerifier(python_verifier, python_verifier)
    assert exc_info.value.code == "ERR_F02_NON_INDEPENDENT_VERIFIERS"


def test_f02_a3_mutation_runner_three_level_separation_no_partial_promotion() -> None:
    """Garante separação em 3 níveis e que 6/7 mutantes mortos permanece INCOMPLETE."""
    manifest = A3MutationRunner.build_manifest(baseline_digest="aa" * 32)
    partial_results = [
        A3MutationRunner.run_mutant(manifest, mid, force_status=MutantStatus.KILLED)
        for mid in PREREGISTERED_A3_MUTANTS[:6]
    ]
    partial_report = A3MutationRunner.aggregate_report(manifest, partial_results)
    assert partial_report.verdict is F02EpistemicStatus.INCOMPLETE
    assert partial_report.incomplete_mutants == ("M07",)
    assert partial_report.killed_count == 6

    full_results = [
        *partial_results,
        A3MutationRunner.run_mutant(manifest, "M07", force_status=MutantStatus.KILLED),
    ]
    full_report = A3MutationRunner.aggregate_report(manifest, full_results)
    assert full_report.verdict is F02EpistemicStatus.VERIFIED
    assert full_report.incomplete_mutants == ()
    assert full_report.killed_count == 7
