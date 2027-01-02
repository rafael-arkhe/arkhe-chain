"""Catálogo adversarial completo `T-001..T-115` (Checklist I) do `LedgerV0616` / `NCA-001`.

Este módulo define os contratos fechados, o índice `O(1)` por `test_id` para todos
os 115 cenários adversariais (`T-001..T-115`) com estado inicial explícito
`NOT_STARTED` (zero falsos positivos) e o avaliador determinístico fail-closed de
cobertura real (sem `unittest.mock` e sem `assert` em código de produção).
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any, TypeGuard

from .adversarial_catalog_specs import _DOMAIN_RANGES, _EXPLICIT_CASE_SPECS
from .contracts import POLICY_VERSION, IntegrityError
from .crypto_and_locks_v0616 import is_hex64, is_nonneg_int, sha256_json

ADVERSARIAL_CATALOG_SCHEMA = "aaca-adversarial-catalog-v0.6.17"
ADVERSARIAL_CATALOG_TOTAL_CASES = 115

_TEST_ID_RE = re.compile(r"\AT-(00[1-9]|0[1-9][0-9]|10[0-9]|11[0-5])\Z")
_COMMIT_SHA_RE = re.compile(r"\A[0-9a-fA-F]{7,64}\Z")

ADVERSARIAL_CATALOG_IDS: tuple[str, ...] = tuple(
    f"T-{idx:03d}" for idx in range(1, ADVERSARIAL_CATALOG_TOTAL_CASES + 1)
)

PRIORITY_SUITE_I_IDS: tuple[str, ...] = (
    "T-010",
    "T-023",
    "T-024",
    "T-030",
    "T-031",
    "T-050",
    "T-063",
    "T-072",
    "T-073",
    "T-092",
    "T-095",
    "T-114",
)

COMPLEMENTARY_BOUNDARY_IDS: tuple[str, ...] = (
    "T-001",
    "T-005",
    "T-018",
    "T-035",
    "T-054",
    "T-068",
    "T-080",
    "T-105",
)

SUITE_I_DOMAIN_IDS: dict[str, tuple[str, ...]] = {
    "CRYPTO_IDENTITY_TRUST_STORE": tuple(f"T-{idx:03d}" for idx in range(1, 16)),
    "STRICT_JSON_SCHEMA_DOS": tuple(f"T-{idx:03d}" for idx in range(16, 31)),
    "PATH_PROVENANCE_KERNEL_LOCKS": tuple(f"T-{idx:03d}" for idx in range(31, 46)),
    "DOMAIN_SEMANTICS_M4_ADJUDICATION": tuple(f"T-{idx:03d}" for idx in range(46, 61)),
    "ANCHOR_ANTI_ROLLBACK_WITNESS": tuple(f"T-{idx:03d}" for idx in range(61, 76)),
    "QUARANTINE_RECOVERY_JOURNALS": tuple(f"T-{idx:03d}" for idx in range(76, 96)),
    "NCA001_ATTESTATION_MANIFEST_GATES": tuple(f"T-{idx:03d}" for idx in range(96, 116)),
}

SUITE_I_CORE_BATCH_IDS: tuple[str, ...] = tuple(
    sorted(
        set(SUITE_I_DOMAIN_IDS["CRYPTO_IDENTITY_TRUST_STORE"])
        | set(SUITE_I_DOMAIN_IDS["STRICT_JSON_SCHEMA_DOS"])
        | set(SUITE_I_DOMAIN_IDS["PATH_PROVENANCE_KERNEL_LOCKS"])
        | set(SUITE_I_DOMAIN_IDS["DOMAIN_SEMANTICS_M4_ADJUDICATION"])
        | set(PRIORITY_SUITE_I_IDS)
        | set(COMPLEMENTARY_BOUNDARY_IDS)
    )
)

SUITE_I_EXT_BATCH_IDS: tuple[str, ...] = tuple(
    tid for tid in ADVERSARIAL_CATALOG_IDS if tid not in set(SUITE_I_CORE_BATCH_IDS)
)

SUITE_I_IMPLEMENTED_IDS: tuple[str, ...] = ADVERSARIAL_CATALOG_IDS

ADVERSARIAL_DEFAULT_EPISTEMIC_BOUNDARY = (
    "LEDGER_V0617_CHECKLIST_I_CATALOG_T001_T115 | "
    "ONLY_EXECUTED_REAL_NO_MOCK_COUNTS_AS_TESTED_PASS | "
    "UNEXECUTED_REMAINS_NOT_STARTED | AGI_NOT_DEMONSTRATED"
)

ADVERSARIAL_TUPLES_MISMATCH = "ADVERSARIAL_TUPLES_MISMATCH"
ADVERSARIAL_PRIORITY_PASS_MISMATCH = "ADVERSARIAL_PRIORITY_PASS_MISMATCH"
ADVERSARIAL_COVERAGE_RATIO_MISMATCH = "ADVERSARIAL_COVERAGE_RATIO_MISMATCH"
ADVERSARIAL_REPORT_SHA256_MISMATCH = "ADVERSARIAL_REPORT_SHA256_MISMATCH"

_PRIORITY_SET: frozenset[str] = frozenset(PRIORITY_SUITE_I_IDS)


def _is_finite_nonneg_number(value: object) -> TypeGuard[int | float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    val = float(value)
    return math.isfinite(val) and val >= 0.0


def _validate_optional_commit_sha(commit_sha: object) -> str | None:
    if commit_sha is None:
        return None
    if not isinstance(commit_sha, str) or not _COMMIT_SHA_RE.fullmatch(commit_sha):
        raise IntegrityError(f"INVALID_ADVERSARIAL_COMMIT_SHA ({commit_sha!r})")
    return commit_sha


def _build_unsigned_coverage_payload(
    *,
    schema: str,
    policy_version: str,
    total_catalog_cases: int,
    executed_real_count: int,
    tested_pass_count: int,
    tested_fail_count: int,
    blocked_count: int,
    not_started_count: int,
    priority_total_count: int,
    priority_pass_count: int,
    passed_ids: Iterable[str],
    failed_ids: Iterable[str],
    blocked_ids: Iterable[str],
    not_started_ids: Iterable[str],
    results_by_id: Mapping[str, AdversarialTestState],
    coverage_ratio: float,
    epistemic_boundary: str,
    commit_sha: str | None = None,
) -> dict[str, Any]:
    """Constrói o payload canônico determinístico usado no cálculo de ``report_sha256``."""
    payload: dict[str, Any] = {
        "schema": schema,
        "policy_version": policy_version,
        "total_catalog_cases": total_catalog_cases,
        "executed_real_count": executed_real_count,
        "tested_pass_count": tested_pass_count,
        "tested_fail_count": tested_fail_count,
        "blocked_count": blocked_count,
        "not_started_count": not_started_count,
        "priority_total_count": priority_total_count,
        "priority_pass_count": priority_pass_count,
        "passed_ids": list(passed_ids),
        "failed_ids": list(failed_ids),
        "blocked_ids": list(blocked_ids),
        "not_started_ids": list(not_started_ids),
        "results_by_id": {tid: results_by_id[tid].value for tid in ADVERSARIAL_CATALOG_IDS},
        "coverage_ratio": coverage_ratio,
        "epistemic_boundary": epistemic_boundary,
    }
    if commit_sha is not None:
        payload["commit_sha"] = commit_sha
    return payload


class AdversarialTestState(str, Enum):
    """Estados fechados de execução do catálogo adversarial `T-001..T-115`."""

    NOT_STARTED = "NOT_STARTED"
    TESTED_PASS = "TESTED_PASS"
    TESTED_FAIL = "TESTED_FAIL"
    BLOCKED = "BLOCKED"


def _validate_test_id(test_id: object) -> str:
    if not isinstance(test_id, str) or not _TEST_ID_RE.fullmatch(test_id):
        raise IntegrityError(f"INVALID_ADVERSARIAL_TEST_ID ({test_id!r})")
    return test_id


@dataclass(frozen=True)
class AdversarialTestCase:
    """Definição imutável de um caso do catálogo adversarial `T-001..T-115`."""

    test_id: str
    domain: str
    title: str
    target_invariant: str
    priority_checklist_i: bool
    initial_state: AdversarialTestState = AdversarialTestState.NOT_STARTED

    def __post_init__(self) -> None:
        _validate_test_id(self.test_id)
        if not isinstance(self.domain, str) or not self.domain.strip():
            raise IntegrityError(f"INVALID_ADVERSARIAL_DOMAIN ({self.test_id})")
        if not isinstance(self.title, str) or not self.title.strip():
            raise IntegrityError(f"INVALID_ADVERSARIAL_TITLE ({self.test_id})")
        if not isinstance(self.target_invariant, str) or not self.target_invariant.strip():
            raise IntegrityError(f"INVALID_ADVERSARIAL_TARGET_INVARIANT ({self.test_id})")
        if not isinstance(self.priority_checklist_i, bool):
            raise IntegrityError(f"INVALID_ADVERSARIAL_PRIORITY_FLAG ({self.test_id})")
        if self.initial_state is not AdversarialTestState.NOT_STARTED:
            raise IntegrityError(
                f"ADVERSARIAL_CATALOG_CASE_MUST_START_NOT_STARTED ({self.test_id}={self.initial_state!r})"
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o caso de teste em dicionário canônico."""
        return {
            "test_id": self.test_id,
            "domain": self.domain,
            "title": self.title,
            "target_invariant": self.target_invariant,
            "priority_checklist_i": self.priority_checklist_i,
            "initial_state": self.initial_state.value,
        }


@dataclass(frozen=True)
class AdversarialExecutionResult:
    """Resultado imutável de execução de um caso adversarial com disciplina anti-gaming."""

    test_id: str
    state: AdversarialTestState
    executed_real: bool
    used_mocks: bool
    evidence_sha256: str | None = None
    detail: str = ""

    def __post_init__(self) -> None:
        _validate_test_id(self.test_id)
        if not isinstance(self.state, AdversarialTestState):
            raise IntegrityError(f"INVALID_ADVERSARIAL_TEST_STATE ({self.test_id}={self.state!r})")
        if not isinstance(self.executed_real, bool):
            raise IntegrityError(f"INVALID_ADVERSARIAL_EXECUTED_REAL_FLAG ({self.test_id})")
        if not isinstance(self.used_mocks, bool):
            raise IntegrityError(f"INVALID_ADVERSARIAL_USED_MOCKS_FLAG ({self.test_id})")
        if not isinstance(self.detail, str):
            raise IntegrityError(f"INVALID_ADVERSARIAL_DETAIL ({self.test_id})")

        if self.state is AdversarialTestState.TESTED_PASS:
            if self.used_mocks:
                raise IntegrityError(f"ADVERSARIAL_MOCKED_PASS_FORBIDDEN ({self.test_id})")
            if not self.executed_real:
                raise IntegrityError(f"ADVERSARIAL_PASS_REQUIRES_REAL_EXECUTION ({self.test_id})")
            if not is_hex64(self.evidence_sha256):
                raise IntegrityError(f"ADVERSARIAL_PASS_REQUIRES_EVIDENCE_SHA256 ({self.test_id})")
        elif self.state is AdversarialTestState.TESTED_FAIL:
            if not self.executed_real:
                raise IntegrityError(f"ADVERSARIAL_FAIL_REQUIRES_REAL_EXECUTION ({self.test_id})")
            if not is_hex64(self.evidence_sha256):
                raise IntegrityError(f"ADVERSARIAL_FAIL_REQUIRES_EVIDENCE_SHA256 ({self.test_id})")
        elif self.state is AdversarialTestState.NOT_STARTED:
            if self.executed_real:
                raise IntegrityError(f"ADVERSARIAL_NOT_STARTED_CANNOT_BE_EXECUTED ({self.test_id})")
            if self.evidence_sha256 is not None and not is_hex64(self.evidence_sha256):
                raise IntegrityError(f"INVALID_ADVERSARIAL_EVIDENCE_SHA256 ({self.test_id})")
        elif self.evidence_sha256 is not None and not is_hex64(self.evidence_sha256):
            raise IntegrityError(f"INVALID_ADVERSARIAL_EVIDENCE_SHA256 ({self.test_id})")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado de execução em dicionário canônico."""
        return {
            "test_id": self.test_id,
            "state": self.state.value,
            "executed_real": self.executed_real,
            "used_mocks": self.used_mocks,
            "evidence_sha256": self.evidence_sha256,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class AdversarialCoverageReport:
    """Relatório determinístico e fail-closed de cobertura do catálogo `T-001..T-115`."""

    total_catalog_cases: int
    executed_real_count: int
    tested_pass_count: int
    tested_fail_count: int
    blocked_count: int
    not_started_count: int
    priority_total_count: int
    priority_pass_count: int
    results_by_id: dict[str, AdversarialTestState]
    passed_ids: tuple[str, ...]
    failed_ids: tuple[str, ...]
    blocked_ids: tuple[str, ...]
    not_started_ids: tuple[str, ...]
    coverage_ratio: float
    report_sha256: str
    epistemic_boundary: str = ADVERSARIAL_DEFAULT_EPISTEMIC_BOUNDARY
    schema: str = ADVERSARIAL_CATALOG_SCHEMA
    policy_version: str = POLICY_VERSION
    commit_sha: str | None = None

    def __post_init__(self) -> None:
        if self.schema != ADVERSARIAL_CATALOG_SCHEMA:
            raise IntegrityError(f"INVALID_ADVERSARIAL_CATALOG_SCHEMA ({self.schema!r})")
        if self.policy_version != POLICY_VERSION:
            raise IntegrityError(f"INVALID_ADVERSARIAL_CATALOG_POLICY ({self.policy_version!r})")
        if not isinstance(self.epistemic_boundary, str) or not self.epistemic_boundary.strip():
            raise IntegrityError("INVALID_ADVERSARIAL_EPISTEMIC_BOUNDARY")
        _validate_optional_commit_sha(self.commit_sha)

        for label, value in (
            ("total_catalog_cases", self.total_catalog_cases),
            ("executed_real_count", self.executed_real_count),
            ("tested_pass_count", self.tested_pass_count),
            ("tested_fail_count", self.tested_fail_count),
            ("blocked_count", self.blocked_count),
            ("not_started_count", self.not_started_count),
            ("priority_total_count", self.priority_total_count),
            ("priority_pass_count", self.priority_pass_count),
        ):
            if not is_nonneg_int(value):
                raise IntegrityError(f"INVALID_ADVERSARIAL_COUNT ({label}={value!r})")

        if self.total_catalog_cases != ADVERSARIAL_CATALOG_TOTAL_CASES:
            raise IntegrityError(
                f"ADVERSARIAL_CATALOG_SIZE_MISMATCH ({self.total_catalog_cases} != {ADVERSARIAL_CATALOG_TOTAL_CASES})"
            )
        if not isinstance(self.results_by_id, dict) or set(self.results_by_id.keys()) != set(
            ADVERSARIAL_CATALOG_IDS
        ):
            raise IntegrityError("ADVERSARIAL_RESULTS_BY_ID_INCOMPLETE_OR_EXTRA")
        for tid, st in self.results_by_id.items():
            if not isinstance(st, AdversarialTestState):
                raise IntegrityError(f"INVALID_ADVERSARIAL_RESULT_STATE ({tid}={st!r})")

        for label, id_tuple in (
            ("passed_ids", self.passed_ids),
            ("failed_ids", self.failed_ids),
            ("blocked_ids", self.blocked_ids),
            ("not_started_ids", self.not_started_ids),
        ):
            if not isinstance(id_tuple, tuple) or not all(isinstance(tid, str) for tid in id_tuple):
                raise IntegrityError(f"INVALID_ADVERSARIAL_LIST_FIELD ({label})")

        if (
            self.tested_pass_count
            + self.tested_fail_count
            + self.blocked_count
            + self.not_started_count
            != self.total_catalog_cases
        ):
            raise IntegrityError("ADVERSARIAL_STATE_COUNTS_SUM_MISMATCH")
        if self.tested_pass_count != len(self.passed_ids):
            raise IntegrityError("ADVERSARIAL_PASSED_COUNT_MISMATCH")
        if self.tested_fail_count != len(self.failed_ids):
            raise IntegrityError("ADVERSARIAL_FAILED_COUNT_MISMATCH")
        if self.blocked_count != len(self.blocked_ids):
            raise IntegrityError("ADVERSARIAL_BLOCKED_COUNT_MISMATCH")
        if self.not_started_count != len(self.not_started_ids):
            raise IntegrityError("ADVERSARIAL_NOT_STARTED_COUNT_MISMATCH")
        if self.executed_real_count != self.tested_pass_count + self.tested_fail_count:
            raise IntegrityError("ADVERSARIAL_EXECUTED_REAL_COUNT_MISMATCH")
        if self.priority_total_count != len(PRIORITY_SUITE_I_IDS):
            raise IntegrityError("ADVERSARIAL_PRIORITY_TOTAL_MISMATCH")
        if self.priority_pass_count > self.priority_total_count:
            raise IntegrityError("ADVERSARIAL_PRIORITY_PASS_EXCEEDS_TOTAL")

        # Recomputação determinística em passagem única O(N) (N=115), sem alocações quadráticas
        expected_passed_list: list[str] = []
        expected_failed_list: list[str] = []
        expected_blocked_list: list[str] = []
        expected_not_started_list: list[str] = []
        expected_priority_pass = 0
        for tid in ADVERSARIAL_CATALOG_IDS:
            st = self.results_by_id[tid]
            if st is AdversarialTestState.TESTED_PASS:
                expected_passed_list.append(tid)
                if tid in _PRIORITY_SET:
                    expected_priority_pass += 1
            elif st is AdversarialTestState.TESTED_FAIL:
                expected_failed_list.append(tid)
            elif st is AdversarialTestState.BLOCKED:
                expected_blocked_list.append(tid)
            else:
                expected_not_started_list.append(tid)

        expected_passed = tuple(expected_passed_list)
        expected_failed = tuple(expected_failed_list)
        expected_blocked = tuple(expected_blocked_list)
        expected_not_started = tuple(expected_not_started_list)

        if (
            self.passed_ids != expected_passed
            or self.failed_ids != expected_failed
            or self.blocked_ids != expected_blocked
            or self.not_started_ids != expected_not_started
        ):
            raise IntegrityError(
                f"{ADVERSARIAL_TUPLES_MISMATCH} "
                f"(passed={len(self.passed_ids)}/{len(expected_passed)}, "
                f"failed={len(self.failed_ids)}/{len(expected_failed)}, "
                f"blocked={len(self.blocked_ids)}/{len(expected_blocked)}, "
                f"not_started={len(self.not_started_ids)}/{len(expected_not_started)})"
            )
        if self.priority_pass_count != expected_priority_pass:
            raise IntegrityError(
                f"{ADVERSARIAL_PRIORITY_PASS_MISMATCH} "
                f"(claimed={self.priority_pass_count}, expected={expected_priority_pass})"
            )
        if not _is_finite_nonneg_number(self.coverage_ratio):
            raise IntegrityError(f"INVALID_ADVERSARIAL_COVERAGE_RATIO ({self.coverage_ratio!r})")
        expected_ratio = round(len(expected_passed) / ADVERSARIAL_CATALOG_TOTAL_CASES, 6)
        if float(self.coverage_ratio) != expected_ratio:
            raise IntegrityError(
                f"{ADVERSARIAL_COVERAGE_RATIO_MISMATCH} "
                f"(claimed={self.coverage_ratio}, expected={expected_ratio})"
            )
        if not is_hex64(self.report_sha256):
            raise IntegrityError("INVALID_ADVERSARIAL_REPORT_SHA256")
        expected_sha = self.compute_report_sha256()
        if self.report_sha256 != expected_sha:
            raise IntegrityError(
                f"{ADVERSARIAL_REPORT_SHA256_MISMATCH} "
                f"(expected={expected_sha}, got={self.report_sha256})"
            )

    def unsigned_payload_dict(self) -> dict[str, Any]:
        """Retorna o payload canônico determinístico usado no cálculo de ``report_sha256``."""
        return _build_unsigned_coverage_payload(
            schema=self.schema,
            policy_version=self.policy_version,
            total_catalog_cases=self.total_catalog_cases,
            executed_real_count=self.executed_real_count,
            tested_pass_count=self.tested_pass_count,
            tested_fail_count=self.tested_fail_count,
            blocked_count=self.blocked_count,
            not_started_count=self.not_started_count,
            priority_total_count=self.priority_total_count,
            priority_pass_count=self.priority_pass_count,
            passed_ids=self.passed_ids,
            failed_ids=self.failed_ids,
            blocked_ids=self.blocked_ids,
            not_started_ids=self.not_started_ids,
            results_by_id=self.results_by_id,
            coverage_ratio=self.coverage_ratio,
            epistemic_boundary=self.epistemic_boundary,
            commit_sha=self.commit_sha,
        )

    def compute_report_sha256(self) -> str:
        """Recomputa o digest SHA-256 canônico sobre o payload determinístico do relatório."""
        return sha256_json(self.unsigned_payload_dict())

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório de cobertura em dicionário canônico."""
        payload = self.unsigned_payload_dict()
        payload["report_sha256"] = self.report_sha256
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AdversarialCoverageReport:
        """Desserializa e valida fail-closed um ``AdversarialCoverageReport`` a partir de mapeamento."""
        if not isinstance(data, Mapping):
            raise IntegrityError("ADVERSARIAL_COVERAGE_REPORT_MUST_BE_DICT")
        raw_results = data.get("results_by_id")
        if not isinstance(raw_results, Mapping):
            raise IntegrityError("ADVERSARIAL_RESULTS_BY_ID_MUST_BE_DICT")
        if len(raw_results) != ADVERSARIAL_CATALOG_TOTAL_CASES or set(raw_results.keys()) != set(
            ADVERSARIAL_CATALOG_IDS
        ):
            raise IntegrityError("ADVERSARIAL_RESULTS_BY_ID_INCOMPLETE_OR_EXTRA")
        results_by_id: dict[str, AdversarialTestState] = {}
        for tid in ADVERSARIAL_CATALOG_IDS:
            raw_st = raw_results.get(tid)
            try:
                results_by_id[tid] = AdversarialTestState(raw_st)
            except ValueError as exc:
                raise IntegrityError(
                    f"INVALID_ADVERSARIAL_RESULT_STATE ({tid}={raw_st!r})"
                ) from exc

        def _str_tuple(field_name: str) -> tuple[str, ...]:
            raw_list = data.get(field_name)
            if not isinstance(raw_list, list) or not all(isinstance(x, str) for x in raw_list):
                raise IntegrityError(f"INVALID_ADVERSARIAL_LIST_FIELD ({field_name})")
            return tuple(raw_list)

        raw_ratio = data.get("coverage_ratio")
        if not _is_finite_nonneg_number(raw_ratio):
            raise IntegrityError(f"INVALID_ADVERSARIAL_COVERAGE_RATIO ({raw_ratio!r})")

        return cls(
            total_catalog_cases=data.get("total_catalog_cases"),  # type: ignore[arg-type]
            executed_real_count=data.get("executed_real_count"),  # type: ignore[arg-type]
            tested_pass_count=data.get("tested_pass_count"),  # type: ignore[arg-type]
            tested_fail_count=data.get("tested_fail_count"),  # type: ignore[arg-type]
            blocked_count=data.get("blocked_count"),  # type: ignore[arg-type]
            not_started_count=data.get("not_started_count"),  # type: ignore[arg-type]
            priority_total_count=data.get("priority_total_count"),  # type: ignore[arg-type]
            priority_pass_count=data.get("priority_pass_count"),  # type: ignore[arg-type]
            results_by_id=results_by_id,
            passed_ids=_str_tuple("passed_ids"),
            failed_ids=_str_tuple("failed_ids"),
            blocked_ids=_str_tuple("blocked_ids"),
            not_started_ids=_str_tuple("not_started_ids"),
            coverage_ratio=float(raw_ratio),
            report_sha256=data.get("report_sha256"),  # type: ignore[arg-type]
            epistemic_boundary=data.get("epistemic_boundary", ""),  # type: ignore[arg-type]
            schema=data.get("schema", ""),  # type: ignore[arg-type]
            policy_version=data.get("policy_version", ""),  # type: ignore[arg-type]
            commit_sha=_validate_optional_commit_sha(data.get("commit_sha")),
        )


# ---------------------------------------------------------------------------
# Definição canônica do catálogo completo T-001..T-115 (estado inicial NOT_STARTED)
# ---------------------------------------------------------------------------


def _domain_for_index(idx: int) -> tuple[str, str]:
    for start, end, domain, default_invariant in _DOMAIN_RANGES:
        if start <= idx <= end:
            return domain, default_invariant
    raise IntegrityError(f"ADVERSARIAL_INDEX_OUT_OF_RANGE ({idx})")


def build_adversarial_catalog() -> dict[str, AdversarialTestCase]:
    """Constrói índice `O(1)` imutável por `test_id` com todos os 115 casos em `NOT_STARTED`."""
    catalog: dict[str, AdversarialTestCase] = {}
    for idx in range(1, ADVERSARIAL_CATALOG_TOTAL_CASES + 1):
        test_id = f"T-{idx:03d}"
        domain, default_invariant = _domain_for_index(idx)
        explicit = _EXPLICIT_CASE_SPECS.get(test_id)
        if explicit is not None:
            title, target_invariant = explicit
        else:
            title = f"Cenário adversarial {test_id} do domínio {domain} (pendente de implementação)"
            target_invariant = default_invariant
        catalog[test_id] = AdversarialTestCase(
            test_id=test_id,
            domain=domain,
            title=title,
            target_invariant=target_invariant,
            priority_checklist_i=(test_id in _PRIORITY_SET),
            initial_state=AdversarialTestState.NOT_STARTED,
        )
    return catalog


ADVERSARIAL_CATALOG: dict[str, AdversarialTestCase] = build_adversarial_catalog()


def get_adversarial_test_case(
    test_id: str,
    *,
    catalog: Mapping[str, AdversarialTestCase] | None = None,
) -> AdversarialTestCase:
    """Consulta `O(1)` por `test_id` no catálogo adversarial, falhando fechado se ausente."""
    valid_id = _validate_test_id(test_id)
    source = ADVERSARIAL_CATALOG if catalog is None else catalog
    case = source.get(valid_id)
    if case is None:
        raise IntegrityError(f"ADVERSARIAL_UNKNOWN_TEST_ID ({valid_id})")
    return case


def _validate_catalog_mapping(
    catalog: Mapping[str, AdversarialTestCase],
) -> None:
    if not isinstance(catalog, Mapping):
        raise IntegrityError("ADVERSARIAL_CATALOG_MUST_BE_MAPPING")
    if len(catalog) != ADVERSARIAL_CATALOG_TOTAL_CASES or set(catalog.keys()) != set(
        ADVERSARIAL_CATALOG_IDS
    ):
        raise IntegrityError(
            f"ADVERSARIAL_CATALOG_INCOMPLETE_OR_EXTRA (len={len(catalog)}, expected={ADVERSARIAL_CATALOG_TOTAL_CASES})"
        )
    for test_id, case in catalog.items():
        if not isinstance(case, AdversarialTestCase):
            raise IntegrityError(f"INVALID_ADVERSARIAL_CATALOG_ENTRY ({test_id!r})")
        if case.test_id != test_id:
            raise IntegrityError(
                f"ADVERSARIAL_CATALOG_KEY_MISMATCH (key={test_id!r}, case={case.test_id!r})"
            )
        if case.initial_state is not AdversarialTestState.NOT_STARTED:
            raise IntegrityError(f"ADVERSARIAL_CATALOG_CASE_MUST_START_NOT_STARTED ({test_id})")


def evaluate_adversarial_coverage(
    results: Iterable[AdversarialExecutionResult],
    *,
    catalog: Mapping[str, AdversarialTestCase] | None = None,
    epistemic_boundary: str = ADVERSARIAL_DEFAULT_EPISTEMIC_BOUNDARY,
    commit_sha: str | None = None,
) -> AdversarialCoverageReport:
    """Calcula a cobertura real fail-closed sobre os 115 casos `T-001..T-115` em tempo `O(N + R)`.

    Garante:
      - Catálogo completo com exatamente 115 IDs únicos (`T-001..T-115`) iniciados em `NOT_STARTED`.
      - Indexação `O(1)` por `test_id` sem varreduras quadráticas.
      - Rejeição fail-closed de IDs desconhecidos, duplicados ou resultados fora de contrato.
      - Casos não executados permanecem explicitamente em `NOT_STARTED` (zero falsos positivos).
      - Validação fail-closed de `commit_sha` quando fornecido e digest determinístico `report_sha256`.
    """
    source_catalog = ADVERSARIAL_CATALOG if catalog is None else catalog
    _validate_catalog_mapping(source_catalog)

    if not isinstance(epistemic_boundary, str) or not epistemic_boundary.strip():
        raise IntegrityError("INVALID_ADVERSARIAL_EPISTEMIC_BOUNDARY")
    validated_commit_sha = _validate_optional_commit_sha(commit_sha)

    observed: dict[str, AdversarialExecutionResult] = {}
    for item in results:
        if not isinstance(item, AdversarialExecutionResult):
            raise IntegrityError(f"INVALID_ADVERSARIAL_EXECUTION_RESULT ({type(item).__name__})")
        if item.test_id not in source_catalog:
            raise IntegrityError(f"ADVERSARIAL_UNKNOWN_TEST_ID ({item.test_id})")
        if item.test_id in observed:
            raise IntegrityError(f"ADVERSARIAL_DUPLICATE_RESULT_ID ({item.test_id})")
        observed[item.test_id] = item

    results_by_id: dict[str, AdversarialTestState] = {}
    passed_list: list[str] = []
    failed_list: list[str] = []
    blocked_list: list[str] = []
    not_started_list: list[str] = []
    priority_total = 0
    priority_pass = 0

    for test_id in ADVERSARIAL_CATALOG_IDS:
        case = source_catalog[test_id]
        if case.priority_checklist_i:
            priority_total += 1
        exec_result = observed.get(test_id)
        state = AdversarialTestState.NOT_STARTED if exec_result is None else exec_result.state
        results_by_id[test_id] = state
        if state is AdversarialTestState.TESTED_PASS:
            passed_list.append(test_id)
            if case.priority_checklist_i:
                priority_pass += 1
        elif state is AdversarialTestState.TESTED_FAIL:
            failed_list.append(test_id)
        elif state is AdversarialTestState.BLOCKED:
            blocked_list.append(test_id)
        else:
            not_started_list.append(test_id)

    executed_real_count = len(passed_list) + len(failed_list)
    coverage_ratio = round(len(passed_list) / ADVERSARIAL_CATALOG_TOTAL_CASES, 6)

    unsigned_payload = _build_unsigned_coverage_payload(
        schema=ADVERSARIAL_CATALOG_SCHEMA,
        policy_version=POLICY_VERSION,
        total_catalog_cases=ADVERSARIAL_CATALOG_TOTAL_CASES,
        executed_real_count=executed_real_count,
        tested_pass_count=len(passed_list),
        tested_fail_count=len(failed_list),
        blocked_count=len(blocked_list),
        not_started_count=len(not_started_list),
        priority_total_count=priority_total,
        priority_pass_count=priority_pass,
        passed_ids=passed_list,
        failed_ids=failed_list,
        blocked_ids=blocked_list,
        not_started_ids=not_started_list,
        results_by_id=results_by_id,
        coverage_ratio=coverage_ratio,
        epistemic_boundary=epistemic_boundary,
        commit_sha=validated_commit_sha,
    )
    report_sha256 = sha256_json(unsigned_payload)

    return AdversarialCoverageReport(
        total_catalog_cases=ADVERSARIAL_CATALOG_TOTAL_CASES,
        executed_real_count=executed_real_count,
        tested_pass_count=len(passed_list),
        tested_fail_count=len(failed_list),
        blocked_count=len(blocked_list),
        not_started_count=len(not_started_list),
        priority_total_count=priority_total,
        priority_pass_count=priority_pass,
        results_by_id=results_by_id,
        passed_ids=tuple(passed_list),
        failed_ids=tuple(failed_list),
        blocked_ids=tuple(blocked_list),
        not_started_ids=tuple(not_started_list),
        coverage_ratio=coverage_ratio,
        report_sha256=report_sha256,
        epistemic_boundary=epistemic_boundary,
        commit_sha=validated_commit_sha,
    )


def validate_scenario_dispatch_table(
    runners: Mapping[str, Callable[..., AdversarialExecutionResult]],
    *,
    expected_ids: Iterable[str] | None = None,
) -> tuple[str, ...]:
    """Valida em tempo `O(N)` um mapa de despacho `O(1)` (`dict[str, Callable]`) por `test_id`."""
    if not isinstance(runners, Mapping):
        raise IntegrityError("ADVERSARIAL_DISPATCH_TABLE_MUST_BE_MAPPING")
    validated_keys: list[str] = []
    for test_id, fn in runners.items():
        valid_id = _validate_test_id(test_id)
        if not callable(fn):
            raise IntegrityError(f"ADVERSARIAL_DISPATCH_ENTRY_NOT_CALLABLE ({valid_id})")
        validated_keys.append(valid_id)
    sorted_keys = tuple(sorted(validated_keys))
    if expected_ids is not None:
        expected_tuple = tuple(sorted(_validate_test_id(tid) for tid in expected_ids))
        if sorted_keys != expected_tuple:
            missing = sorted(set(expected_tuple) - set(sorted_keys))
            extra = sorted(set(sorted_keys) - set(expected_tuple))
            raise IntegrityError(
                f"ADVERSARIAL_DISPATCH_TABLE_MISMATCH (missing={missing}, extra={extra})"
            )
    return sorted_keys


__all__ = [
    "ADVERSARIAL_CATALOG",
    "ADVERSARIAL_CATALOG_IDS",
    "ADVERSARIAL_CATALOG_SCHEMA",
    "ADVERSARIAL_CATALOG_TOTAL_CASES",
    "ADVERSARIAL_COVERAGE_RATIO_MISMATCH",
    "ADVERSARIAL_DEFAULT_EPISTEMIC_BOUNDARY",
    "ADVERSARIAL_PRIORITY_PASS_MISMATCH",
    "ADVERSARIAL_REPORT_SHA256_MISMATCH",
    "ADVERSARIAL_TUPLES_MISMATCH",
    "COMPLEMENTARY_BOUNDARY_IDS",
    "PRIORITY_SUITE_I_IDS",
    "SUITE_I_CORE_BATCH_IDS",
    "SUITE_I_DOMAIN_IDS",
    "SUITE_I_EXT_BATCH_IDS",
    "SUITE_I_IMPLEMENTED_IDS",
    "AdversarialCoverageReport",
    "AdversarialExecutionResult",
    "AdversarialTestCase",
    "AdversarialTestState",
    "build_adversarial_catalog",
    "evaluate_adversarial_coverage",
    "get_adversarial_test_case",
    "validate_scenario_dispatch_table",
]
