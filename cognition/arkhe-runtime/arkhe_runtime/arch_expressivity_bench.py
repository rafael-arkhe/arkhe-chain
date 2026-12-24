"""Portão ARCH-G2: Composição de Permutações em $S_5$ e Fronteira Negativa Fail-Closed.

Define o contrato imutável e o motor determinístico de falsificação arquitetural L2:
- `PermutationCompositionReport`: relatório canônico com digest SHA-256 de composição
  algébrica no grupo simétrico não solúvel $S_5$ para comprimentos crescentes
  $L \\in \\{4, 8, 16, 32\\}$.
- `NegativeBoundaryCase` e `NegativeBoundaryBenchmarkReport`: evidência estruturada e
  vinculada por digest do que a arquitetura explicitamente **não** resolve.
- Códigos de rejeição fail-closed `REASON_ARCH_G2_*` para integração com
  `PretrainingPromotionGate` e `PretrainingModelRegistry`.
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from arkhe_runtime.eval_receipt import canonical_json_bytes, normalize_canonical_float

ARCH_G2_CONTRACT_VERSION = "arkhe.arch-g2.s5-negative-boundary.v1"
ARCH_G2_GROUP_NAME = "S5"
ARCH_G2_REQUIRED_LENGTHS: tuple[int, ...] = (4, 8, 16, 32)
ARCH_G2_DEFAULT_THRESHOLD = 0.95
ARCH_G2_DEFAULT_INSTANCES_PER_LENGTH = 16

PERMUTATION_COMPOSITION_REPORT_DOMAIN = b"ARKHE:ARCH_G2:PERMUTATION_COMPOSITION_REPORT:v1\x00"
NEGATIVE_BOUNDARY_REPORT_DOMAIN = b"ARKHE:ARCH_G2:NEGATIVE_BOUNDARY_REPORT:v1\x00"

EXPRESSIVITY_CLASS_TC0 = "TC0"
EXPRESSIVITY_CLASS_NC1 = "NC1"
EXPRESSIVITY_CLASS_HYBRID_EXPLICIT_STATE = "HYBRID_EXPLICIT_STATE"
ALLOWED_EXPRESSIVITY_CLASSES: frozenset[str] = frozenset(
    {
        EXPRESSIVITY_CLASS_TC0,
        EXPRESSIVITY_CLASS_NC1,
        EXPRESSIVITY_CLASS_HYBRID_EXPLICIT_STATE,
    }
)

PERMUTATION_STATUS_IN_CLASS = "IN_CLASS"
PERMUTATION_STATUS_OUT_OF_CLASS = "OUT_OF_CLASS"
ALLOWED_PERMUTATION_DECLARED_STATUSES: frozenset[str] = frozenset(
    {
        PERMUTATION_STATUS_IN_CLASS,
        PERMUTATION_STATUS_OUT_OF_CLASS,
    }
)

REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS = "ARCH_G2_UNDECLARED_OUT_OF_CLASS"
REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE = "ARCH_G2_MISSING_NEGATIVE_EVIDENCE"
REASON_ARCH_G2_DIGEST_MISMATCH = "ARCH_G2_DIGEST_MISMATCH"
REASON_ARCH_G2_INVALID_REPORT = "ARCH_G2_INVALID_REPORT"
REASON_ARCH_G2_EMPTY_NEGATIVE_BOUNDARY = "ARCH_G2_EMPTY_NEGATIVE_BOUNDARY"


class ArchExpressivityBenchError(ValueError):
    """Erro fail-closed do benchmark de expressividade e fronteira negativa (ARCH-G2)."""

    def __init__(self, message: str, *, reason: str = REASON_ARCH_G2_INVALID_REPORT) -> None:
        super().__init__(message)
        self.reason = reason


def _sha256_domain(domain: bytes, payload: Mapping[str, Any]) -> str:
    return hashlib.sha256(domain + canonical_json_bytes(payload)).hexdigest()


def _normalize_accuracy(value: Any, *, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ArchExpressivityBenchError(
            f"ARCH-G2: {field_name} deve ser número finito em [0.0, 1.0].",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )
    fval = float(value)
    if not math.isfinite(fval) or fval < 0.0 or fval > 1.0:
        raise ArchExpressivityBenchError(
            f"ARCH-G2: {field_name} fora do intervalo válido [0.0, 1.0]: {fval!r}.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )
    return normalize_canonical_float(fval)


@dataclass(frozen=True)
class PermutationCompositionReport:
    """Relatório canônico e imutável de composição algébrica de permutações em $S_5$."""

    seed: int
    accuracy_by_length: Mapping[int, float]
    threshold: float
    passed: bool
    declared_status: str
    report_digest: str
    group_name: str = ARCH_G2_GROUP_NAME
    lengths: tuple[int, ...] = ARCH_G2_REQUIRED_LENGTHS

    def canonical_payload(self) -> dict[str, Any]:
        norm_lengths = [int(length) for length in self.lengths]
        norm_acc: dict[str, float] = {}
        for raw_len, raw_acc in sorted(
            ((int(k), v) for k, v in self.accuracy_by_length.items()),
            key=lambda item: item[0],
        ):
            norm_acc[str(raw_len)] = _normalize_accuracy(
                raw_acc,
                field_name=f"accuracy_by_length[{raw_len}]",
            )
        return {
            "accuracy_by_length": norm_acc,
            "contract_version": ARCH_G2_CONTRACT_VERSION,
            "declared_status": str(self.declared_status).strip().upper(),
            "group_name": str(self.group_name).strip().upper(),
            "lengths": norm_lengths,
            "passed": bool(self.passed),
            "seed": int(self.seed),
            "threshold": _normalize_accuracy(self.threshold, field_name="threshold"),
        }

    def compute_digest(self) -> str:
        """Calcula o digest SHA-256 canônico com separador de domínio ARCH-G2."""
        return _sha256_domain(PERMUTATION_COMPOSITION_REPORT_DOMAIN, self.canonical_payload())


@dataclass(frozen=True)
class NegativeBoundaryCase:
    """Caso individual de fronteira negativa demonstrando limite empírico da arquitetura."""

    problem_class: str
    theoretical_class_required: str
    observed_accuracy: float
    max_expected_accuracy: float
    confirmed_failure: bool

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "confirmed_failure": bool(self.confirmed_failure),
            "max_expected_accuracy": _normalize_accuracy(
                self.max_expected_accuracy,
                field_name="max_expected_accuracy",
            ),
            "observed_accuracy": _normalize_accuracy(
                self.observed_accuracy,
                field_name="observed_accuracy",
            ),
            "problem_class": str(self.problem_class).strip(),
            "theoretical_class_required": str(self.theoretical_class_required).strip().upper(),
        }


@dataclass(frozen=True)
class NegativeBoundaryBenchmarkReport:
    """Relatório estruturado de fronteira negativa vinculado por digest SHA-256 canônico."""

    cases: tuple[NegativeBoundaryCase, ...]
    report_digest: str

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "cases": [case.canonical_payload() for case in self.cases],
            "contract_version": ARCH_G2_CONTRACT_VERSION,
        }

    def compute_digest(self) -> str:
        """Calcula o digest SHA-256 canônico com separador de domínio ARCH-G2."""
        return _sha256_domain(NEGATIVE_BOUNDARY_REPORT_DOMAIN, self.canonical_payload())


__all__ = [
    "ALLOWED_EXPRESSIVITY_CLASSES",
    "ALLOWED_PERMUTATION_DECLARED_STATUSES",
    "ARCH_G2_CONTRACT_VERSION",
    "ARCH_G2_DEFAULT_INSTANCES_PER_LENGTH",
    "ARCH_G2_DEFAULT_THRESHOLD",
    "ARCH_G2_GROUP_NAME",
    "ARCH_G2_REQUIRED_LENGTHS",
    "EXPRESSIVITY_CLASS_HYBRID_EXPLICIT_STATE",
    "EXPRESSIVITY_CLASS_NC1",
    "EXPRESSIVITY_CLASS_TC0",
    "NEGATIVE_BOUNDARY_REPORT_DOMAIN",
    "PERMUTATION_COMPOSITION_REPORT_DOMAIN",
    "PERMUTATION_STATUS_IN_CLASS",
    "PERMUTATION_STATUS_OUT_OF_CLASS",
    "REASON_ARCH_G2_DIGEST_MISMATCH",
    "REASON_ARCH_G2_EMPTY_NEGATIVE_BOUNDARY",
    "REASON_ARCH_G2_INVALID_REPORT",
    "REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE",
    "REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS",
    "ArchExpressivityBenchError",
    "NegativeBoundaryBenchmarkReport",
    "NegativeBoundaryCase",
    "PermutationCompositionReport",
]
