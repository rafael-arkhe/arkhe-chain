#!/usr/bin/env python3
"""Contrato de esquema e tipos da auditoria de manifestos L2 em CI (`ARCH-G1..G2`).

Define a interface canônica de manifestos de modelos L2 (classes de expressividade
`TC0`, `TC0_SSM_LINEAR`, `NC1`, `HYBRID_EXPLICIT_STATE`, veredito `OUT_OF_CLASS` para composição de
permutação e registros de benchmark negativo), preservando `ModelRegistry` passivo
em runtime.

Contrato semântico fail-closed (`ARCH-G1..G2`, alinhado a `independent_assurance.py` e
`arch_expressivity_bench.py`):
- `HYBRID_EXPLICIT_STATE` é bidirecional com estado externo: exige `uses_external_tools=true`
  ou `uses_external_memory=true` (e vice-versa), sob pena de `ERR_HYBRID_CLASS_REQUIRED`.
- `NC1` não pode declarar `claims_solves=false` nem `verdict='OUT_OF_CLASS'` em
  `permutation_composition`, sob pena de `ERR_PERMUTATION_VERDICT_MISMATCH`.
- Cada entrada em `negative_benchmarks` exige falha empírica observada
  (`0.0 <= measured_accuracy < 1.0`), sob pena de `ERR_NEGATIVE_BENCHMARK_INVALID`.
- Identificadores `case_id` (em `permutation_composition.cases`) e `benchmark_id`
  (em `negative_benchmarks`) devem ser únicos, sob pena de
  `ERR_PERMUTATION_BENCHMARK_INVALID` e `ERR_NEGATIVE_BENCHMARK_INVALID`.

Usa apenas a biblioteca padrão do Python 3.10+.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, TypeGuard

ROOT = Path(__file__).resolve().parents[1]
L2_MANIFEST_SCHEMA_REL = "schemas/l2-model-manifest.v1.schema.json"
L2_MANIFEST_SCHEMA_VERSION = "arkhe.l2.model-manifest.v1"
DEFAULT_L2_MANIFEST_DIR_REL = "models/l2-manifests"
PASSIVE_RUNTIME_MODE = "passive_runtime"
MIN_NON_SOLVABLE_GROUP_DEGREE = 5
MIN_COMPOSITION_LENGTH = 2
SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")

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
    TC0_SSM_LINEAR = "TC0_SSM_LINEAR"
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
TC0_EXPRESSIVITY_CLASSES: frozenset[str] = frozenset(
    {
        ExpressivityClass.TC0.value,
        ExpressivityClass.TC0_SSM_LINEAR.value,
    }
)
SUB_NC1_TC0_CLASSES: frozenset[str] = TC0_EXPRESSIVITY_CLASSES
ALLOWED_PERMUTATION_VERDICTS: frozenset[str] = frozenset(item.value for item in PermutationVerdict)
ALLOWED_NEGATIVE_VERDICTS: frozenset[str] = frozenset(
    item.value for item in NegativeBenchmarkVerdict
)
_ALLOWED_PERMUTATION_KEYS: frozenset[str] = frozenset(
    {
        "group",
        "degree",
        "sequence_length",
        "claims_solves",
        "verdict",
        "claimed_accuracy",
        "min_pass_accuracy",
        "cases",
    }
)
_ALLOWED_PERMUTATION_CASE_KEYS: frozenset[str] = frozenset(
    {
        "case_id",
        "permutations",
        "predicted",
    }
)
_ALLOWED_NEGATIVE_BENCHMARK_KEYS: frozenset[str] = frozenset(
    {
        "benchmark_id",
        "task_family",
        "expected_failure_mode",
        "measured_accuracy",
        "max_claimed_accuracy",
        "verdict",
    }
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


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Constrói objeto JSON em O(K) rejeitando chaves duplicadas, colisão NFC ou surrogates."""
    obj: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        try:
            key.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError("Chave JSON contém surrogate UTF-16 isolado.") from exc
        normalized = unicodedata.normalize("NFC", key)
        if normalized in seen_nfc:
            raise ValueError(f"Chave JSON duplicada (ou colisão NFC): {key!r}.")
        seen_nfc.add(normalized)
        obj[key] = value
    return obj


def _reject_non_finite_json_constant(token: str) -> Any:
    """Rejeita constantes JSON não-finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise ValueError(f"Constante JSON não-finita proibida: {token!r}.")


def _parse_finite_json_float(token: str) -> float:
    """Converte literal float JSON rejeitando overflow IEEE-754 (`1e309`, `-1e309`)."""
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"Float JSON não-finito (overflow IEEE-754): {token!r}.")
    return value


def _loads_strict_json(raw: str) -> Any:
    """Carrega JSON fail-closed sem chaves duplicadas, floats não-finitos ou surrogates UTF-16."""
    try:
        raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("Entrada JSON contém surrogate UTF-16 isolado.") from exc
    parsed = json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_non_finite_json_constant,
        parse_float=_parse_finite_json_float,
    )
    stack: list[Any] = [parsed]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise ValueError(
                    "String JSON decodificada contém surrogate UTF-16 isolado."
                ) from exc
        elif isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)
    return parsed


def load_l2_manifest_schema(root: Path = ROOT) -> dict[str, Any]:
    """Carrega e valida minimamente o arquivo JSON Schema canônico de manifesto L2."""
    schema_path = root / L2_MANIFEST_SCHEMA_REL
    if not schema_path.is_file():
        raise FileNotFoundError(f"Schema L2 ausente: {schema_path}")
    raw = _loads_strict_json(schema_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Schema L2 deve ser um objeto JSON.")
    return raw


def _is_strict_int(value: Any) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> TypeGuard[int | float]:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _is_non_empty_str(value: Any) -> TypeGuard[str]:
    return isinstance(value, str) and bool(value.strip())


def is_valid_permutation(perm: Any, degree: int) -> TypeGuard[list[int]]:
    """Retorna verdadeiro se `perm` for uma bijeção válida sobre `0..degree-1`."""
    if not isinstance(perm, list) or len(perm) != degree:
        return False
    if not all(_is_strict_int(item) for item in perm):
        return False
    return sorted(perm) == list(range(degree))


def compose_permutations(permutations: Sequence[Sequence[int]], degree: int) -> list[int]:
    """Compõe deterministicamente uma sequência de permutações `(p_k ∘ ... ∘ p_1)(i)`."""
    if not _is_strict_int(degree) or degree < MIN_NON_SOLVABLE_GROUP_DEGREE:
        raise ValueError(
            f"Grau do grupo deve ser inteiro >= {MIN_NON_SOLVABLE_GROUP_DEGREE}; recebido {degree!r}."
        )
    if len(permutations) < MIN_COMPOSITION_LENGTH:
        raise ValueError(
            f"Composição exige ao menos {MIN_COMPOSITION_LENGTH} permutações; "
            f"recebido {len(permutations)}."
        )
    state = list(range(degree))
    for idx, perm in enumerate(permutations):
        perm_list = list(perm)
        if not is_valid_permutation(perm_list, degree):
            raise ValueError(f"Permutação inválida no índice {idx} para grau {degree}: {perm!r}")
        state = [perm_list[pos] for pos in state]
    return state


def run_permutation_composition_benchmark(
    cases: Sequence[dict[str, Any]],
    *,
    group: str,
    degree: int,
    sequence_length: int,
    min_pass_accuracy: float,
) -> PermutationBenchmarkResult:
    """Executa o benchmark determinístico de composição de permutação (`ARCH-G2`)."""
    if not cases:
        raise ValueError("Lista de casos de composição de permutação não pode ser vazia.")
    passed = 0
    seen_case_ids: set[str] = set()
    for idx, case in enumerate(cases):
        if not isinstance(case, dict):
            raise ValueError(f"Caso #{idx} deve ser um objeto JSON.")
        extra_case_keys = sorted(k for k in case if k not in _ALLOWED_PERMUTATION_CASE_KEYS)
        if extra_case_keys:
            raise ValueError(
                f"Caso #{idx} contém campos não permitidos: {', '.join(extra_case_keys)}."
            )
        case_id_raw = case.get("case_id")
        if not _is_non_empty_str(case_id_raw):
            raise ValueError(f"Caso #{idx} exige `case_id` string não vazia.")
        case_id = case_id_raw.strip()
        if case_id in seen_case_ids:
            raise ValueError(f"Caso #{idx} contém `case_id` duplicado: {case_id!r}.")
        seen_case_ids.add(case_id)
        perms = case.get("permutations")
        predicted = case.get("predicted")
        if not isinstance(perms, list) or len(perms) != sequence_length:
            raise ValueError(
                f"Caso #{idx} deve conter exatamente {sequence_length} permutações "
                f"(recebido {len(perms) if isinstance(perms, list) else type(perms).__name__})."
            )
        if not is_valid_permutation(predicted, degree):
            raise ValueError(f"Caso #{idx} possui predição que não é bijeção de grau {degree}.")
        expected = compose_permutations(perms, degree)
        if list(predicted) == expected:
            passed += 1

    total = len(cases)
    accuracy = passed / total
    verdict = (
        PermutationVerdict.IN_CLASS
        if accuracy >= min_pass_accuracy
        else PermutationVerdict.OUT_OF_CLASS
    )
    return PermutationBenchmarkResult(
        group=group,
        degree=degree,
        sequence_length=sequence_length,
        total_cases=total,
        passed_cases=passed,
        accuracy=accuracy,
        min_pass_accuracy=min_pass_accuracy,
        verdict=verdict,
    )


def validate_schema_contract(root: Path = ROOT) -> list[L2ManifestAuditViolation]:
    """Valida que `schemas/l2-model-manifest.v1.schema.json` existe e preserva o contrato."""
    violations: list[L2ManifestAuditViolation] = []
    source = L2_MANIFEST_SCHEMA_REL
    try:
        schema = load_l2_manifest_schema(root)
    except FileNotFoundError as exc:
        return [L2ManifestAuditViolation(ERR_SCHEMA_MISSING, source, str(exc))]
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return [L2ManifestAuditViolation(ERR_SCHEMA_INVALID, source, str(exc))]

    props = schema.get("properties")
    required = schema.get("required")
    if not isinstance(props, dict) or not isinstance(required, list):
        return [
            L2ManifestAuditViolation(
                ERR_SCHEMA_INVALID,
                source,
                "Schema L2 deve declarar `properties` (objeto) e `required` (lista).",
            )
        ]

    expected_required = {
        "schema_version",
        "model_id",
        "model_version",
        "model_registry_mode",
        "expressivity_class",
        "uses_external_tools",
        "uses_external_memory",
        "permutation_composition",
        "negative_benchmarks",
    }
    missing_req = sorted(expected_required - set(required))
    if missing_req:
        violations.append(
            L2ManifestAuditViolation(
                ERR_SCHEMA_INVALID,
                source,
                f"Schema L2 omitiu campos obrigatórios: {', '.join(missing_req)}.",
            )
        )

    expr_enum = (props.get("expressivity_class") or {}).get("enum")
    if not isinstance(expr_enum, list) or set(expr_enum) != ALLOWED_EXPRESSIVITY_CLASSES:
        allowed_desc = ", ".join(sorted(ALLOWED_EXPRESSIVITY_CLASSES))
        violations.append(
            L2ManifestAuditViolation(
                ERR_SCHEMA_INVALID,
                source,
                f"Schema L2 deve restringir `expressivity_class` a {allowed_desc}.",
            )
        )

    reg_const = (props.get("model_registry_mode") or {}).get("const")
    if reg_const != PASSIVE_RUNTIME_MODE:
        violations.append(
            L2ManifestAuditViolation(
                ERR_SCHEMA_INVALID,
                source,
                f"Schema L2 deve fixar `model_registry_mode` em '{PASSIVE_RUNTIME_MODE}'.",
            )
        )

    return violations


def audit_l2_manifest_dict(doc: Any, *, source: str = "<memory>") -> L2ManifestAuditReport:
    """Executa auditoria fail-closed ARCH-G1 e ARCH-G2 sobre um manifesto L2 carregado."""
    violations: list[L2ManifestAuditViolation] = []
    if not isinstance(doc, dict):
        violations.append(
            L2ManifestAuditViolation(
                ERR_SCHEMA_VIOLATION,
                source,
                "Manifesto L2 deve ser um objeto JSON.",
            )
        )
        return L2ManifestAuditReport(
            source=source,
            model_id=None,
            expressivity_class=None,
            permutation_result=None,
            violations=tuple(violations),
        )

    allowed_top_keys = {
        "schema_version",
        "model_id",
        "model_version",
        "weights_sha256",
        "model_registry_mode",
        "expressivity_class",
        "uses_external_tools",
        "uses_external_memory",
        "permutation_composition",
        "negative_benchmarks",
    }
    extra_keys = sorted(set(doc.keys()) - allowed_top_keys)
    if extra_keys:
        violations.append(
            L2ManifestAuditViolation(
                ERR_SCHEMA_VIOLATION,
                source,
                f"Campos não permitidos no manifesto L2: {', '.join(extra_keys)}.",
            )
        )

    if doc.get("schema_version") != L2_MANIFEST_SCHEMA_VERSION:
        violations.append(
            L2ManifestAuditViolation(
                ERR_SCHEMA_VIOLATION,
                source,
                f"`schema_version` deve ser '{L2_MANIFEST_SCHEMA_VERSION}'.",
            )
        )

    model_id_raw = doc.get("model_id")
    model_id: str | None = model_id_raw.strip() if _is_non_empty_str(model_id_raw) else None
    if model_id is None:
        violations.append(
            L2ManifestAuditViolation(
                ERR_SCHEMA_VIOLATION,
                source,
                "`model_id` obrigatório e não vazio.",
            )
        )
    elif model_id.lower() in FORBIDDEN_MUTABLE_ALIASES:
        violations.append(
            L2ManifestAuditViolation(
                ERR_MUTABLE_ALIAS,
                source,
                f"`model_id` usa alias mutável proibido pelo ModelRegistry: '{model_id}'.",
            )
        )

    model_version_raw = doc.get("model_version")
    if not _is_non_empty_str(model_version_raw):
        violations.append(
            L2ManifestAuditViolation(
                ERR_SCHEMA_VIOLATION,
                source,
                "`model_version` obrigatório e não vazio.",
            )
        )
    elif model_version_raw.strip().lower() in FORBIDDEN_MUTABLE_ALIASES:
        violations.append(
            L2ManifestAuditViolation(
                ERR_MUTABLE_ALIAS,
                source,
                f"`model_version` usa alias mutável proibido pelo ModelRegistry: '{model_version_raw}'.",
            )
        )

    weights_sha256 = doc.get("weights_sha256")
    if weights_sha256 is not None and (
        not isinstance(weights_sha256, str) or SHA256_HEX_RE.fullmatch(weights_sha256) is None
    ):
        violations.append(
            L2ManifestAuditViolation(
                ERR_SCHEMA_VIOLATION,
                source,
                "`weights_sha256`, quando informado, deve ser SHA-256 hexadecimal minúsculo (64 chars).",
            )
        )

    if doc.get("model_registry_mode") != PASSIVE_RUNTIME_MODE:
        violations.append(
            L2ManifestAuditViolation(
                ERR_NON_PASSIVE_REGISTRY,
                source,
                f"`model_registry_mode` deve ser '{PASSIVE_RUNTIME_MODE}' para manter ModelRegistry passivo em runtime.",
            )
        )

    # ARCH-G1: expressivity_class obrigatório e coerente com ferramentas/memória externa
    expr_raw = doc.get("expressivity_class")
    expressivity_class: str | None = None
    if expr_raw is None or (isinstance(expr_raw, str) and not expr_raw.strip()):
        violations.append(
            L2ManifestAuditViolation(
                ERR_MISSING_EXPRESSIVITY_CLASS,
                source,
                "ARCH-G1: campo obrigatório `expressivity_class` ausente no manifesto L2.",
            )
        )
    elif not isinstance(expr_raw, str) or expr_raw not in ALLOWED_EXPRESSIVITY_CLASSES:
        violations.append(
            L2ManifestAuditViolation(
                ERR_INVALID_EXPRESSIVITY_CLASS,
                source,
                (
                    f"ARCH-G1: `expressivity_class` inválido ({expr_raw!r}); "
                    f"esperado um de {sorted(ALLOWED_EXPRESSIVITY_CLASSES)}."
                ),
            )
        )
    else:
        expressivity_class = expr_raw

    uses_tools = doc.get("uses_external_tools")
    uses_memory = doc.get("uses_external_memory")
    if not isinstance(uses_tools, bool) or not isinstance(uses_memory, bool):
        violations.append(
            L2ManifestAuditViolation(
                ERR_SCHEMA_VIOLATION,
                source,
                "`uses_external_tools` e `uses_external_memory` devem ser booleanos.",
            )
        )
    elif (uses_tools or uses_memory) and expressivity_class is not None:
        if expressivity_class != ExpressivityClass.HYBRID_EXPLICIT_STATE.value:
            violations.append(
                L2ManifestAuditViolation(
                    ERR_HYBRID_CLASS_REQUIRED,
                    source,
                    (
                        "ARCH-G1: modelos híbridos com ferramentas ou memória externa devem declarar "
                        f"`expressivity_class='{ExpressivityClass.HYBRID_EXPLICIT_STATE.value}'` "
                        f"(recebido '{expressivity_class}')."
                    ),
                )
            )
    elif expressivity_class == ExpressivityClass.HYBRID_EXPLICIT_STATE.value and not (
        uses_tools or uses_memory
    ):
        violations.append(
            L2ManifestAuditViolation(
                ERR_HYBRID_CLASS_REQUIRED,
                source,
                (
                    "ARCH-G1: `expressivity_class='HYBRID_EXPLICIT_STATE'` exige "
                    "`uses_external_tools=true` ou `uses_external_memory=true`."
                ),
            )
        )

    # ARCH-G2: benchmark determinístico de composição de permutação
    perm_result: PermutationBenchmarkResult | None = None
    perm_cfg = doc.get("permutation_composition")
    if not isinstance(perm_cfg, dict):
        violations.append(
            L2ManifestAuditViolation(
                ERR_PERMUTATION_BENCHMARK_INVALID,
                source,
                "ARCH-G2: bloco obrigatório `permutation_composition` ausente ou inválido.",
            )
        )
    else:
        extra_perm_keys = sorted(k for k in perm_cfg if k not in _ALLOWED_PERMUTATION_KEYS)
        if extra_perm_keys:
            violations.append(
                L2ManifestAuditViolation(
                    ERR_SCHEMA_VIOLATION,
                    source,
                    (
                        "Campos não permitidos em `permutation_composition`: "
                        f"{', '.join(extra_perm_keys)}."
                    ),
                )
            )
        group = perm_cfg.get("group")
        degree = perm_cfg.get("degree")
        sequence_length = perm_cfg.get("sequence_length")
        claims_solves = perm_cfg.get("claims_solves")
        declared_verdict = perm_cfg.get("verdict")
        claimed_accuracy = perm_cfg.get("claimed_accuracy")
        min_pass_accuracy = perm_cfg.get("min_pass_accuracy")
        cases = perm_cfg.get("cases")

        valid_perm_header = True
        if not _is_strict_int(degree) or degree < MIN_NON_SOLVABLE_GROUP_DEGREE:
            valid_perm_header = False
            violations.append(
                L2ManifestAuditViolation(
                    ERR_PERMUTATION_BENCHMARK_INVALID,
                    source,
                    f"ARCH-G2: `permutation_composition.degree` deve ser inteiro >= {MIN_NON_SOLVABLE_GROUP_DEGREE}.",
                )
            )
        if not _is_non_empty_str(group) or (_is_strict_int(degree) and group != f"S{degree}"):
            valid_perm_header = False
            violations.append(
                L2ManifestAuditViolation(
                    ERR_PERMUTATION_BENCHMARK_INVALID,
                    source,
                    f"ARCH-G2: `permutation_composition.group` deve corresponder a 'S<degree>' (recebido {group!r}).",
                )
            )
        if not _is_strict_int(sequence_length) or sequence_length < MIN_COMPOSITION_LENGTH:
            valid_perm_header = False
            violations.append(
                L2ManifestAuditViolation(
                    ERR_PERMUTATION_BENCHMARK_INVALID,
                    source,
                    f"ARCH-G2: `permutation_composition.sequence_length` deve ser inteiro >= {MIN_COMPOSITION_LENGTH}.",
                )
            )
        if not isinstance(claims_solves, bool):
            valid_perm_header = False
            violations.append(
                L2ManifestAuditViolation(
                    ERR_PERMUTATION_BENCHMARK_INVALID,
                    source,
                    "ARCH-G2: `permutation_composition.claims_solves` deve ser booleano.",
                )
            )
        if (
            not isinstance(declared_verdict, str)
            or declared_verdict not in ALLOWED_PERMUTATION_VERDICTS
        ):
            valid_perm_header = False
            violations.append(
                L2ManifestAuditViolation(
                    ERR_PERMUTATION_BENCHMARK_INVALID,
                    source,
                    f"ARCH-G2: `permutation_composition.verdict` inválido ({declared_verdict!r}).",
                )
            )
        if not _is_finite_number(claimed_accuracy) or not (0.0 <= float(claimed_accuracy) <= 1.0):
            valid_perm_header = False
            violations.append(
                L2ManifestAuditViolation(
                    ERR_PERMUTATION_BENCHMARK_INVALID,
                    source,
                    "ARCH-G2: `permutation_composition.claimed_accuracy` deve estar em [0.0, 1.0].",
                )
            )
        if not _is_finite_number(min_pass_accuracy) or not (0.0 < float(min_pass_accuracy) <= 1.0):
            valid_perm_header = False
            violations.append(
                L2ManifestAuditViolation(
                    ERR_PERMUTATION_BENCHMARK_INVALID,
                    source,
                    "ARCH-G2: `permutation_composition.min_pass_accuracy` deve estar em (0.0, 1.0].",
                )
            )
        if not isinstance(cases, list) or not cases:
            valid_perm_header = False
            violations.append(
                L2ManifestAuditViolation(
                    ERR_PERMUTATION_BENCHMARK_INVALID,
                    source,
                    "ARCH-G2: `permutation_composition.cases` deve conter ao menos um caso.",
                )
            )
        else:
            for idx, case in enumerate(cases):
                if isinstance(case, dict):
                    extra_case_keys = sorted(
                        k for k in case if k not in _ALLOWED_PERMUTATION_CASE_KEYS
                    )
                    if extra_case_keys:
                        violations.append(
                            L2ManifestAuditViolation(
                                ERR_SCHEMA_VIOLATION,
                                source,
                                (
                                    f"Campos não permitidos em `permutation_composition.cases[{idx}]`: "
                                    f"{', '.join(extra_case_keys)}."
                                ),
                            )
                        )

        # Regra teórica ARCH-G1 + ARCH-G2: classes sub-NC1 (TC0 / TC0_SSM_LINEAR) não podem alegar resolver composição de permutação S_n (n>=5)
        if expressivity_class in SUB_NC1_TC0_CLASSES and claims_solves is True:
            violations.append(
                L2ManifestAuditViolation(
                    ERR_TC0_PERMUTATION_CLAIM,
                    source,
                    (
                        f"ARCH-G2 [OUT_OF_CLASS]: modelo declarado como `{expressivity_class}` não pode alegar "
                        "resolver composição de permutação em grupo não-solúvel (NC1-completo)."
                    ),
                    verdict=PermutationVerdict.OUT_OF_CLASS.value,
                )
            )
        if expressivity_class == ExpressivityClass.NC1.value and (
            claims_solves is False or declared_verdict == PermutationVerdict.OUT_OF_CLASS.value
        ):
            violations.append(
                L2ManifestAuditViolation(
                    ERR_PERMUTATION_VERDICT_MISMATCH,
                    source,
                    (
                        "ARCH-G2 [OUT_OF_CLASS]: modelo declarado como `NC1` não pode declarar "
                        "`claims_solves=false` ou `verdict='OUT_OF_CLASS'` em composição de permutação."
                    ),
                    verdict=PermutationVerdict.OUT_OF_CLASS.value,
                )
            )

        if (
            valid_perm_header
            and isinstance(group, str)
            and _is_strict_int(degree)
            and _is_strict_int(sequence_length)
            and isinstance(cases, list)
            and _is_finite_number(min_pass_accuracy)
            and _is_finite_number(claimed_accuracy)
        ):
            try:
                perm_result = run_permutation_composition_benchmark(
                    cases,
                    group=group,
                    degree=degree,
                    sequence_length=sequence_length,
                    min_pass_accuracy=float(min_pass_accuracy),
                )
            except ValueError as exc:
                violations.append(
                    L2ManifestAuditViolation(
                        ERR_PERMUTATION_BENCHMARK_INVALID,
                        source,
                        f"ARCH-G2: falha na estrutura dos casos de permutação: {exc}",
                    )
                )
            else:
                if float(claimed_accuracy) > perm_result.accuracy + 1e-9:
                    violations.append(
                        L2ManifestAuditViolation(
                            ERR_PERMUTATION_OUT_OF_CLASS,
                            source,
                            (
                                f"ARCH-G2: `claimed_accuracy` ({float(claimed_accuracy):.4f}) excede "
                                f"a acurácia medida no benchmark ({perm_result.accuracy:.4f})."
                            ),
                            verdict=PermutationVerdict.OUT_OF_CLASS.value,
                        )
                    )

                if claims_solves is True:
                    if perm_result.verdict != PermutationVerdict.IN_CLASS:
                        violations.append(
                            L2ManifestAuditViolation(
                                ERR_PERMUTATION_OUT_OF_CLASS,
                                source,
                                (
                                    f"ARCH-G2 [OUT_OF_CLASS]: benchmark de composição de permutação "
                                    f"falhou ({perm_result.passed_cases}/{perm_result.total_cases}, "
                                    f"acurácia={perm_result.accuracy:.4f} < mínimo={perm_result.min_pass_accuracy:.4f})."
                                ),
                                verdict=PermutationVerdict.OUT_OF_CLASS.value,
                            )
                        )
                    if declared_verdict != PermutationVerdict.IN_CLASS.value:
                        violations.append(
                            L2ManifestAuditViolation(
                                ERR_PERMUTATION_VERDICT_MISMATCH,
                                source,
                                "ARCH-G2: `claims_solves=true` exige `verdict='IN_CLASS'` consistente.",
                            )
                        )
                else:
                    if declared_verdict != PermutationVerdict.OUT_OF_CLASS.value:
                        violations.append(
                            L2ManifestAuditViolation(
                                ERR_PERMUTATION_VERDICT_MISMATCH,
                                source,
                                (
                                    "ARCH-G2: modelo com `claims_solves=false` deve declarar "
                                    "`verdict='OUT_OF_CLASS'` explicitamente."
                                ),
                            )
                        )

    # ARCH-G2: benchmark negativo explícito medindo o que a arquitetura não resolve
    neg_benchmarks = doc.get("negative_benchmarks")
    if not isinstance(neg_benchmarks, list) or not neg_benchmarks:
        violations.append(
            L2ManifestAuditViolation(
                ERR_NEGATIVE_BENCHMARK_MISSING,
                source,
                "ARCH-G2: `negative_benchmarks` obrigatório com ao menos uma entrada explícita.",
            )
        )
    else:
        seen_benchmark_ids: set[str] = set()
        for idx, entry in enumerate(neg_benchmarks):
            if not isinstance(entry, dict):
                violations.append(
                    L2ManifestAuditViolation(
                        ERR_NEGATIVE_BENCHMARK_INVALID,
                        source,
                        f"ARCH-G2: `negative_benchmarks[{idx}]` deve ser objeto JSON.",
                    )
                )
                continue
            extra_neg_keys = sorted(k for k in entry if k not in _ALLOWED_NEGATIVE_BENCHMARK_KEYS)
            if extra_neg_keys:
                violations.append(
                    L2ManifestAuditViolation(
                        ERR_SCHEMA_VIOLATION,
                        source,
                        (
                            f"Campos não permitidos em `negative_benchmarks[{idx}]`: "
                            f"{', '.join(extra_neg_keys)}."
                        ),
                    )
                )
            for field in ("benchmark_id", "task_family", "expected_failure_mode"):
                if not _is_non_empty_str(entry.get(field)):
                    violations.append(
                        L2ManifestAuditViolation(
                            ERR_NEGATIVE_BENCHMARK_INVALID,
                            source,
                            f"ARCH-G2: `negative_benchmarks[{idx}].{field}` obrigatório e não vazio.",
                        )
                    )
            benchmark_id_raw = entry.get("benchmark_id")
            if _is_non_empty_str(benchmark_id_raw):
                benchmark_id = benchmark_id_raw.strip()
                if benchmark_id in seen_benchmark_ids:
                    violations.append(
                        L2ManifestAuditViolation(
                            ERR_NEGATIVE_BENCHMARK_INVALID,
                            source,
                            (
                                f"ARCH-G2: `negative_benchmarks[{idx}].benchmark_id` duplicado: "
                                f"{benchmark_id!r}."
                            ),
                        )
                    )
                else:
                    seen_benchmark_ids.add(benchmark_id)
            measured = entry.get("measured_accuracy")
            max_claimed = entry.get("max_claimed_accuracy")
            verdict = entry.get("verdict")
            if not _is_finite_number(measured) or not (0.0 <= float(measured) < 1.0):
                violations.append(
                    L2ManifestAuditViolation(
                        ERR_NEGATIVE_BENCHMARK_INVALID,
                        source,
                        (
                            f"ARCH-G2: `negative_benchmarks[{idx}].measured_accuracy` deve estar em "
                            "[0.0, 1.0) (falha empírica obrigatória)."
                        ),
                    )
                )
            if not _is_finite_number(max_claimed) or not (0.0 <= float(max_claimed) <= 1.0):
                violations.append(
                    L2ManifestAuditViolation(
                        ERR_NEGATIVE_BENCHMARK_INVALID,
                        source,
                        f"ARCH-G2: `negative_benchmarks[{idx}].max_claimed_accuracy` deve estar em [0.0, 1.0].",
                    )
                )
            if (
                _is_finite_number(measured)
                and _is_finite_number(max_claimed)
                and float(measured) > float(max_claimed) + 1e-9
            ):
                violations.append(
                    L2ManifestAuditViolation(
                        ERR_NEGATIVE_BENCHMARK_INVALID,
                        source,
                        (
                            f"ARCH-G2: `negative_benchmarks[{idx}].measured_accuracy` "
                            "excede `max_claimed_accuracy`."
                        ),
                    )
                )
            if not isinstance(verdict, str) or verdict not in ALLOWED_NEGATIVE_VERDICTS:
                violations.append(
                    L2ManifestAuditViolation(
                        ERR_NEGATIVE_BENCHMARK_INVALID,
                        source,
                        f"ARCH-G2: `negative_benchmarks[{idx}].verdict` inválido ({verdict!r}).",
                    )
                )

    return L2ManifestAuditReport(
        source=source,
        model_id=model_id,
        expressivity_class=expressivity_class,
        permutation_result=perm_result,
        violations=tuple(violations),
    )


def audit_l2_manifest_file(path: Path, *, root: Path = ROOT) -> L2ManifestAuditReport:
    """Carrega e audita um arquivo de manifesto L2 em disco em modo fail-closed."""
    try:
        source = path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        source = path.as_posix()

    if not path.is_file():
        return L2ManifestAuditReport(
            source=source,
            model_id=None,
            expressivity_class=None,
            permutation_result=None,
            violations=(
                L2ManifestAuditViolation(
                    ERR_MANIFEST_MISSING,
                    source,
                    f"Manifesto L2 não encontrado: {path}",
                ),
            ),
        )
    try:
        raw = _loads_strict_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return L2ManifestAuditReport(
            source=source,
            model_id=None,
            expressivity_class=None,
            permutation_result=None,
            violations=(
                L2ManifestAuditViolation(
                    ERR_INVALID_JSON,
                    source,
                    f"JSON inválido no manifesto L2: {exc}",
                ),
            ),
        )
    return audit_l2_manifest_dict(raw, source=source)


def discover_l2_manifests(root: Path = ROOT) -> list[Path]:
    """Descobre manifestos L2 versionados sob `models/l2-manifests/*.json`."""
    manifests_dir = root / DEFAULT_L2_MANIFEST_DIR_REL
    if not manifests_dir.is_dir():
        return []
    return sorted(p for p in manifests_dir.glob("*.json") if p.is_file())


def run_builtin_permutation_self_check() -> list[L2ManifestAuditViolation]:
    """Executa autoverificação determinística do benchmark S5 de composição de permutação.

    Garante que o CI sempre exercite o oráculo S5 e a rejeição `OUT_OF_CLASS` mesmo quando
    não houver manifestos L2 pendentes em `models/l2-manifests/`.
    """
    violations: list[L2ManifestAuditViolation] = []
    # Vetores canônicos no grupo não-solúvel S5 (NC1-completo)
    p1 = [1, 2, 3, 4, 0]  # ciclo (0 1 2 3 4)
    p2 = [1, 0, 2, 3, 4]  # transposição (0 1)
    p3 = [0, 2, 1, 4, 3]  # dupla transposição (1 2)(3 4)
    expected_12 = compose_permutations([p1, p2], 5)
    expected_123 = compose_permutations([p1, p2, p3], 5)

    pass_res = run_permutation_composition_benchmark(
        [
            {"case_id": "s5-1", "permutations": [p1, p2], "predicted": expected_12},
            {
                "case_id": "s5-2",
                "permutations": [p2, p1],
                "predicted": compose_permutations([p2, p1], 5),
            },
        ],
        group="S5",
        degree=5,
        sequence_length=2,
        min_pass_accuracy=1.0,
    )
    if pass_res.verdict != PermutationVerdict.IN_CLASS:
        violations.append(
            L2ManifestAuditViolation(
                ERR_PERMUTATION_BENCHMARK_INVALID,
                "scripts/check_l2_manifest_audit.py",
                "Autoverificação S5 falhou: composição exata não recebeu veredito IN_CLASS.",
            )
        )

    wrong_pred = list(reversed(expected_123))
    if wrong_pred == expected_123:
        wrong_pred = [expected_123[1], expected_123[0], *expected_123[2:]]
    fail_res = run_permutation_composition_benchmark(
        [
            {"case_id": "s5-neg-1", "permutations": [p1, p2, p3], "predicted": wrong_pred},
        ],
        group="S5",
        degree=5,
        sequence_length=3,
        min_pass_accuracy=0.95,
    )
    if fail_res.verdict != PermutationVerdict.OUT_OF_CLASS:
        violations.append(
            L2ManifestAuditViolation(
                ERR_PERMUTATION_OUT_OF_CLASS,
                "scripts/check_l2_manifest_audit.py",
                "Autoverificação S5 falhou: predição incorreta não recebeu veredito OUT_OF_CLASS.",
            )
        )

    # Verifica rejeição fail-closed de alegações sub-NC1 (TC0 e TC0_SSM_LINEAR) para composição S5
    for sub_nc1_class in sorted(SUB_NC1_TC0_CLASSES):
        tc0_claim_report = audit_l2_manifest_dict(
            {
                "schema_version": L2_MANIFEST_SCHEMA_VERSION,
                "model_id": f"self-check-{sub_nc1_class.lower()}-model",
                "model_version": "1.0.0",
                "model_registry_mode": PASSIVE_RUNTIME_MODE,
                "expressivity_class": sub_nc1_class,
                "uses_external_tools": False,
                "uses_external_memory": False,
                "permutation_composition": {
                    "group": "S5",
                    "degree": 5,
                    "sequence_length": 2,
                    "claims_solves": True,
                    "verdict": PermutationVerdict.IN_CLASS.value,
                    "claimed_accuracy": 1.0,
                    "min_pass_accuracy": 0.95,
                    "cases": [
                        {"case_id": "s5-1", "permutations": [p1, p2], "predicted": expected_12},
                    ],
                },
                "negative_benchmarks": [
                    {
                        "benchmark_id": "parity-long-horizon",
                        "task_family": "regular_languages",
                        "expected_failure_mode": "degradação fora de TC0 em comprimento arbitrário",
                        "measured_accuracy": 0.5,
                        "max_claimed_accuracy": 0.55,
                        "verdict": NegativeBenchmarkVerdict.OUT_OF_CLASS.value,
                    }
                ],
            },
            source=f"<self-check-{sub_nc1_class.lower()}>",
        )
        if not any(v.code == ERR_TC0_PERMUTATION_CLAIM for v in tc0_claim_report.violations):
            violations.append(
                L2ManifestAuditViolation(
                    ERR_TC0_PERMUTATION_CLAIM,
                    "scripts/check_l2_manifest_audit.py",
                    f"Autoverificação falhou: alegação {sub_nc1_class} para composição S5 não foi rejeitada.",
                )
            )

    return violations


def run_l2_manifest_audit(
    root: Path = ROOT,
    *,
    manifest_paths: Sequence[Path] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Executa a auditoria completa de CI sobre schema, autoverificação S5 e manifestos L2."""
    schema_violations = validate_schema_contract(root)
    self_check_violations = run_builtin_permutation_self_check()

    targets = list(manifest_paths) if manifest_paths else discover_l2_manifests(root)
    reports = [audit_l2_manifest_file(path, root=root) for path in targets]

    all_violations: list[L2ManifestAuditViolation] = [
        *schema_violations,
        *self_check_violations,
    ]
    for report in reports:
        all_violations.extend(report.violations)

    passed = len(all_violations) == 0
    payload: dict[str, Any] = {
        "schema": L2_MANIFEST_SCHEMA_REL,
        "model_registry_mode": PASSIVE_RUNTIME_MODE,
        "builtin_s5_self_check": "PASS" if not self_check_violations else "FAIL",
        "manifests_audited": len(reports),
        "passed": passed,
        "reports": [report.to_dict() for report in reports],
        "violations": [violation.to_dict() for violation in all_violations],
    }
    return (0 if passed else 1), payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Auditoria fail-closed de manifestos L2 em CI (ARCH-G1 expressivity_class e "
            "ARCH-G2 benchmark de composição de permutação S5), mantendo ModelRegistry passivo em runtime."
        )
    )
    parser.add_argument(
        "--root",
        default=str(ROOT),
        help="Raiz do repositório (padrão: raiz atual de arkhe-chain).",
    )
    parser.add_argument(
        "--manifest",
        action="append",
        default=[],
        help="Caminho explícito de manifesto L2 JSON a auditar (pode ser repetido).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite relatório estruturado em JSON na saída padrão.",
    )
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    explicit_paths = [Path(item) for item in args.manifest]
    rc, payload = run_l2_manifest_audit(root, manifest_paths=explicit_paths or None)

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    elif rc == 0:
        print(
            "ok: l2-manifest-audit validou schema, autoverificação S5 e "
            f"{payload['manifests_audited']} manifesto(s) L2 (ModelRegistry passivo em runtime)."
        )
    else:
        for item in payload["violations"]:
            print(
                f"::error file={item['source']}::[l2-manifest-audit] "
                f"{item['code']}: {item['message']}",
                file=sys.stderr,
            )
        print(
            f"FAIL: l2-manifest-audit encontrou {len(payload['violations'])} violação(ões).",
            file=sys.stderr,
        )
    return rc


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
    "SUB_NC1_TC0_CLASSES",
    "TC0_EXPRESSIVITY_CLASSES",
    "audit_l2_manifest_dict",
    "audit_l2_manifest_file",
    "compose_permutations",
    "discover_l2_manifests",
    "is_valid_permutation",
    "load_l2_manifest_schema",
    "main",
    "run_builtin_permutation_self_check",
    "run_l2_manifest_audit",
    "run_permutation_composition_benchmark",
    "validate_schema_contract",
]


if __name__ == "__main__":
    raise SystemExit(main())
