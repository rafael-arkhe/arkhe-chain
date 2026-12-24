"""Testes consumidores do verificador cruzado independente AACA-F0.2 (`TC-157..TC-210`)."""

from __future__ import annotations

from arkhe_runtime.aaca_f02_verifier import (
    CrashInjectionHarnessProtocol,
    CrossVerificationReport,
    F02EpistemicStatus,
    F02VerifierProtocol,
)


def test_f02_protocol_contracts_are_runtime_checkable() -> None:
    """Garante que os protocolos e o relatório de verificação cruzada estão publicados."""
    assert hasattr(F02VerifierProtocol, "verify_batch")
    assert hasattr(CrashInjectionHarnessProtocol, "execute_transition")
    assert hasattr(CrashInjectionHarnessProtocol, "reopen_and_replay")
    report = CrossVerificationReport(
        primary_verifier_id="python-ref",
        secondary_verifier_id="rust-independent",
        total_cases=0,
        all_matched=False,
        mismatched_case_ids=(),
        primary_report_sha256="a" * 64,
        secondary_report_sha256="b" * 64,
        epistemic_state=F02EpistemicStatus.DIVERGENT,
    )
    assert report.epistemic_state is F02EpistemicStatus.DIVERGENT
