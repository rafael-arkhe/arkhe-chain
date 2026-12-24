#!/usr/bin/env python3
"""Contrato de esquema e tipos da auditoria de manifestos L2 em CI (`ARCH-G1..G2`).

Define a interface canônica de manifestos de modelos L2 (classes de expressividade
`TC0`, `NC1`, `HYBRID_EXPLICIT_STATE`, veredito `OUT_OF_CLASS` para composição de
permutação e registros de benchmark negativo), preservando `ModelRegistry` passivo
em runtime.

Usa apenas a biblioteca padrão do Python 3.10+.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
L2_MANIFEST_SCHEMA_REL = "schemas/l2-model-manifest.v1.schema.json"
L2_MANIFEST_SCHEMA_VERSION = "arkhe.l2.model-manifest.v1"
DEFAULT_L2_MANIFEST_DIR_REL = "models/l2-manifests"
PASSIVE_RUNTIME_MODE = "passive_runtime"
MIN_NON_SOLVABLE_GROUP_DEGREE = 5
MIN_COMPOSITION_LENGTH = 2
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

FORBIDDEN_MUTABLE_ALIASES: frozenset[str] = frozenset(
    {
        "latest",
        "current",
        "stable",
        "prod",
        "production",
        "default",
        "canary",
        "staging",
        "head",
        "main",
    }
)


class ExpressivityClass(str, Enum):
    """Classes teóricas canônicas de expressividade arquitetural (`ARCH-G1`)."""

    TC0 = "TC0"
    NC1 = "NC1"
    HYBRID_EXPLICIT_STATE = "HYBRID_EXPLICIT_STATE"


class PermutationVerdict(str, Enum):
    """Veredito determinístico do benchmark de composição de permutação (`ARCH-G2`)."""

    IN_CLASS = "IN_CLASS"
    OUT_OF_CLASS = "OUT_OF_CLASS"


class NegativeBenchmarkVerdict(str, Enum):
    """Veredito canônico de entradas em `negative_benchmarks`."""

    OUT_OF_CLASS = "OUT_OF_CLASS"
    BOUNDED_FAILURE = "BOUNDED_FAILURE"


ALLOWED_EXPRESSIVITY_CLASSES: frozenset[str] = frozenset(item.value for item in ExpressivityClass)
ALLOWED_PERMUTATION_VERDICTS: frozenset[str] = frozenset(item.value for item in PermutationVerdict)
ALLOWED_NEGATIVE_VERDICTS: frozenset[str] = frozenset(
    item.value for item in NegativeBenchmarkVerdict
)

ERR_SCHEMA_MISSING = "L2_MANIFEST_SCHEMA_MISSING"
ERR_SCHEMA_INVALID = "L2_MANIFEST_SCHEMA_INVALID"
ERR_MANIFEST_MISSING = "L2_MANIFEST_MISSING"
ERR_INVALID_JSON = "L2_MANIFEST_INVALID_JSON"
ERR_SCHEMA_VIOLATION = "L2_MANIFEST_SCHEMA_VIOLATION"
ERR_MUTABLE_ALIAS = "L2_MANIFEST_MUTABLE_ALIAS"
ERR_NON_PASSIVE_REGISTRY = "L2_MANIFEST_NON_PASSIVE_REGISTRY"
ERR_MISSING_EXPRESSIVITY_CLASS = "L2_MANIFEST_MISSING_EXPRESSIVITY_CLASS"
ERR_INVALID_EXPRESSIVITY_CLASS = "L2_MANIFEST_INVALID_EXPRESSIVITY_CLASS"
ERR_HYBRID_CLASS_REQUIRED = "L2_MANIFEST_HYBRID_CLASS_REQUIRED"
ERR_TC0_PERMUTATION_CLAIM = "L2_MANIFEST_TC0_PERMUTATION_CLAIM_OUT_OF_CLASS"
ERR_PERMUTATION_BENCHMARK_INVALID = "L2_MANIFEST_PERMUTATION_BENCHMARK_INVALID"
ERR_PERMUTATION_OUT_OF_CLASS = "L2_MANIFEST_PERMUTATION_OUT_OF_CLASS"
ERR_PERMUTATION_VERDICT_MISMATCH = "L2_MANIFEST_PERMUTATION_VERDICT_MISMATCH"
ERR_NEGATIVE_BENCHMARK_MISSING = "L2_MANIFEST_NEGATIVE_BENCHMARK_MISSING"
ERR_NEGATIVE_BENCHMARK_INVALID = "L2_MANIFEST_NEGATIVE_BENCHMARK_INVALID"


@dataclass(frozen=True)
class L2ManifestAuditViolation:
    """Violação determinística fail-closed detectada na auditoria L2."""

    code: str
    source: str
    message: str
    verdict: str = PermutationVerdict.OUT_OF_CLASS.value

    def format_annotation(self) -> str:
        return f"::error file={self.source}::[l2-manifest-audit] {self.code}: {self.message}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "source": self.source,
            "message": self.message,
            "verdict": self.verdict,
        }


@dataclass(frozen=True)
class PermutationBenchmarkResult:
    """Resultado determinístico da execução do benchmark de composição de permutação."""

    group: str
    degree: int
    sequence_length: int
    total_cases: int
    passed_cases: int
    accuracy: float
    min_pass_accuracy: float
    verdict: PermutationVerdict

    def to_dict(self) -> dict[str, Any]:
        return {
            "group": self.group,
            "degree": self.degree,
            "sequence_length": self.sequence_length,
            "total_cases": self.total_cases,
            "passed_cases": self.passed_cases,
            "accuracy": self.accuracy,
            "min_pass_accuracy": self.min_pass_accuracy,
            "verdict": self.verdict.value,
        }


@dataclass(frozen=True)
class L2ManifestAuditReport:
    """Relatório estruturado da auditoria de um manifesto L2."""

    source: str
    model_id: str | None
    expressivity_class: str | None
    permutation_result: PermutationBenchmarkResult | None
    violations: tuple[L2ManifestAuditViolation, ...]

    @property
    def passed(self) -> bool:
        return len(self.violations) == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "model_id": self.model_id,
            "expressivity_class": self.expressivity_class,
            "passed": self.passed,
            "permutation_result": (
                self.permutation_result.to_dict() if self.permutation_result is not None else None
            ),
            "violations": [item.to_dict() for item in self.violations],
        }


def load_l2_manifest_schema(root: Path = ROOT) -> dict[str, Any]:
    """Carrega e valida minimamente o arquivo JSON Schema canônico de manifesto L2."""
    schema_path = root / L2_MANIFEST_SCHEMA_REL
    if not schema_path.is_file():
        raise FileNotFoundError(f"Schema L2 ausente: {schema_path}")
    raw = json.loads(schema_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Schema L2 deve ser um objeto JSON.")
    return raw


__all__ = [
    "ALLOWED_EXPRESSIVITY_CLASSES",
    "ALLOWED_NEGATIVE_VERDICTS",
    "ALLOWED_PERMUTATION_VERDICTS",
    "DEFAULT_L2_MANIFEST_DIR_REL",
    "ERR_HYBRID_CLASS_REQUIRED",
    "ERR_INVALID_EXPRESSIVITY_CLASS",
    "ERR_INVALID_JSON",
    "ERR_MANIFEST_MISSING",
    "ERR_MISSING_EXPRESSIVITY_CLASS",
    "ERR_MUTABLE_ALIAS",
    "ERR_NEGATIVE_BENCHMARK_INVALID",
    "ERR_NEGATIVE_BENCHMARK_MISSING",
    "ERR_NON_PASSIVE_REGISTRY",
    "ERR_PERMUTATION_BENCHMARK_INVALID",
    "ERR_PERMUTATION_OUT_OF_CLASS",
    "ERR_PERMUTATION_VERDICT_MISMATCH",
    "ERR_SCHEMA_INVALID",
    "ERR_SCHEMA_MISSING",
    "ERR_SCHEMA_VIOLATION",
    "ERR_TC0_PERMUTATION_CLAIM",
    "ExpressivityClass",
    "FORBIDDEN_MUTABLE_ALIASES",
    "L2ManifestAuditReport",
    "L2ManifestAuditViolation",
    "L2_MANIFEST_SCHEMA_REL",
    "L2_MANIFEST_SCHEMA_VERSION",
    "MIN_COMPOSITION_LENGTH",
    "MIN_NON_SOLVABLE_GROUP_DEGREE",
    "NegativeBenchmarkVerdict",
    "PASSIVE_RUNTIME_MODE",
    "PermutationBenchmarkResult",
    "PermutationVerdict",
    "ROOT",
    "SHA256_HEX_RE",
    "load_l2_manifest_schema",
]
