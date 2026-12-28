"""Testes de contrato para a interface pública de scripts/validate_e01_operator_review.py."""

from __future__ import annotations

import dataclasses
import inspect
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import validate_e01_operator_review as validator  # noqa: E402


def test_public_contract_types_and_signature() -> None:
    assert dataclasses.is_dataclass(validator.ReviewValidationResult)
    result = validator.ReviewValidationResult(
        valid=False,
        status="PENDING_HUMAN_REVIEW",
        decision=None,
        is_pending=True,
        reason_codes=(validator.E01_PENDING_NOT_ALLOWED,),
        errors=("Registro pendente bloqueado em modo fail-closed.",),
    )
    assert result.to_dict()["valid"] is False
    assert result.to_dict()["reason_codes"] == [validator.E01_PENDING_NOT_ALLOWED]

    sig = inspect.signature(validator.validate_operator_review)
    assert list(sig.parameters.keys()) == ["record", "allow_pending"]
    assert sig.parameters["allow_pending"].kind is inspect.Parameter.KEYWORD_ONLY
    assert sig.parameters["allow_pending"].default is False


def test_deterministic_rejection_codes_catalog() -> None:
    expected_codes = {
        "E01_INVALID_SCHEMA",
        "E01_MISSING_REQUIRED_FIELDS",
        "E01_INVALID_KIT_SHA256",
        "E01_INVALID_STATUS",
        "E01_INVALID_DECISION",
        "E01_STATUS_DECISION_MISMATCH",
        "E01_PENDING_NOT_ALLOWED",
        "E01_IMPLICIT_APPROVAL_SUBTEXT",
        "E01_UNCONFIRMED_TUTORIAL_READ",
        "E01_MISSING_OR_INVALID_REVIEWED_AT",
        "E01_MISSING_EXPECTED_HASH_SOURCE",
        "E01_MISSING_REFERENCES",
        "E01_SPOOFED_INDEPENDENT_REVIEW",
        "E01_INSUFFICIENT_OBSERVATIONS",
        "E01_SCOPE_PROMOTION_BLOCKED",
    }
    assert expected_codes.issubset(validator.REJECTION_CODES)
    for code in validator.REJECTION_CODES:
        assert code.startswith("E01_")
        assert getattr(validator, code) == code


def load_tests(
    loader: unittest.TestLoader,
    tests: unittest.TestSuite,
    pattern: str | None,
) -> unittest.TestSuite:
    del loader, tests, pattern
    suite = unittest.TestSuite()
    for name, obj in sorted(globals().items()):
        if name.startswith("test_") and callable(obj):
            suite.addTest(unittest.FunctionTestCase(obj))
    return suite
