"""Catálogo adversarial completo `T-001..T-115` (Checklist I) do `LedgerV0616` / `NCA-001`.

Este módulo define os contratos fechados, o índice `O(1)` por `test_id` para todos
os 115 cenários adversariais (`T-001..T-115`) com estado inicial explícito
`NOT_STARTED` (zero falsos positivos) e o avaliador determinístico fail-closed de
cobertura real (sem `unittest.mock` e sem `assert` em código de produção).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any

from .contracts import POLICY_VERSION, IntegrityError
from .crypto_and_locks_v0616 import is_hex64, is_nonneg_int, sha256_json

ADVERSARIAL_CATALOG_SCHEMA = "aaca-adversarial-catalog-v0.6.17"
ADVERSARIAL_CATALOG_TOTAL_CASES = 115

_TEST_ID_RE = re.compile(r"^T-(00[1-9]|0[1-9][0-9]|10[0-9]|11[0-5])$")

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

SUITE_I_IMPLEMENTED_IDS: tuple[str, ...] = tuple(
    sorted(set(PRIORITY_SUITE_I_IDS) | set(COMPLEMENTARY_BOUNDARY_IDS))
)

ADVERSARIAL_DEFAULT_EPISTEMIC_BOUNDARY = (
    "LEDGER_V0617_CHECKLIST_I_CATALOG_T001_T115 | "
    "ONLY_EXECUTED_REAL_NO_MOCK_COUNTS_AS_TESTED_PASS | "
    "UNEXECUTED_REMAINS_NOT_STARTED | AGI_NOT_DEMONSTRATED"
)


class AdversarialTestState(str, Enum):
    """Estados fechados de execução do catálogo adversarial `T-001..T-115`."""

    NOT_STARTED = "NOT_STARTED"
    TESTED_PASS = "TESTED_PASS"
    TESTED_FAIL = "TESTED_FAIL"
    BLOCKED = "BLOCKED"


def _validate_test_id(test_id: object) -> str:
    if not isinstance(test_id, str) or not _TEST_ID_RE.match(test_id):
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

    def __post_init__(self) -> None:
        if self.schema != ADVERSARIAL_CATALOG_SCHEMA:
            raise IntegrityError(f"INVALID_ADVERSARIAL_CATALOG_SCHEMA ({self.schema!r})")
        if self.policy_version != POLICY_VERSION:
            raise IntegrityError(f"INVALID_ADVERSARIAL_CATALOG_POLICY ({self.policy_version!r})")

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
        if not is_hex64(self.report_sha256):
            raise IntegrityError("INVALID_ADVERSARIAL_REPORT_SHA256")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório de cobertura em dicionário canônico."""
        return {
            "schema": self.schema,
            "policy_version": self.policy_version,
            "total_catalog_cases": self.total_catalog_cases,
            "executed_real_count": self.executed_real_count,
            "tested_pass_count": self.tested_pass_count,
            "tested_fail_count": self.tested_fail_count,
            "blocked_count": self.blocked_count,
            "not_started_count": self.not_started_count,
            "priority_total_count": self.priority_total_count,
            "priority_pass_count": self.priority_pass_count,
            "passed_ids": list(self.passed_ids),
            "failed_ids": list(self.failed_ids),
            "blocked_ids": list(self.blocked_ids),
            "not_started_ids": list(self.not_started_ids),
            "results_by_id": {
                tid: self.results_by_id[tid].value for tid in ADVERSARIAL_CATALOG_IDS
            },
            "coverage_ratio": self.coverage_ratio,
            "epistemic_boundary": self.epistemic_boundary,
            "report_sha256": self.report_sha256,
        }


# ---------------------------------------------------------------------------
# Definição canônica do catálogo completo T-001..T-115 (estado inicial NOT_STARTED)
# ---------------------------------------------------------------------------

_DOMAIN_RANGES: tuple[tuple[int, int, str, str], ...] = (
    (1, 15, "CRYPTO_IDENTITY_TRUST_STORE", "Ed25519 por principal e imutabilidade do trust store"),
    (16, 30, "STRICT_JSON_SCHEMA_DOS", "JSON estrito F0.1, limites anti-DoS e schema fechado"),
    (31, 45, "PATH_PROVENANCE_KERNEL_LOCKS", "Anti-symlink, allowed_root e travas de kernel"),
    (46, 60, "DOMAIN_SEMANTICS_M4_ADJUDICATION", "Semântica de domínio, adjudicação e recibos M4"),
    (61, 75, "ANCHOR_ANTI_ROLLBACK_WITNESS", "AnchorAuthorityService, anti-rollback e testemunha"),
    (76, 95, "QUARANTINE_RECOVERY_JOURNALS", "Quarentena, recuperação de cauda e journals"),
    (
        96,
        115,
        "NCA001_ATTESTATION_MANIFEST_GATES",
        "Adaptador NCA-001, atestação, manifesto e gates",
    ),
)

_EXPLICIT_CASE_SPECS: dict[str, tuple[str, str]] = {
    "T-001": (
        "Rejeição fail-closed de assinatura Ed25519 forjada ou principal não registrado (rogue)",
        "I-5: verificação Ed25519 somente por chaves públicas registradas",
    ),
    "T-005": (
        "Replay histórico com revogação por época (revoked_at_anchor_seq)",
        "I-5: fronteira temporal de revogação no AuthorityTrustStore",
    ),
    "T-010": (
        "Bloqueio de reativação/sobrescrita de principal revogado e mutação de trust store selado",
        "I-5 / G1: PRINCIPAL_REVOKED_REUSE_FORBIDDEN e TRUST_STORE_SEALED_IMMUTABLE",
    ),
    "T-018": (
        "Rejeição fail-closed de UTF-8 inválido e tipo de entrada inválido em strict_json_loads",
        "F0.1: desserialização JSON estrita sem coerção silenciosa",
    ),
    "T-023": (
        "Rejeição fail-closed de chaves JSON duplicadas e constantes NaN/Infinity",
        "F0.1 / K1-K24: DUPLICATE_JSON_KEY_REJECTED e NON_JSON_CONSTANT_REJECTED",
    ),
    "T-024": (
        "Rejeição fail-closed de excesso de profundidade e tamanho máximo JSON anti-DoS",
        "F0.1 / K1-K24: JSON_DOS_LIMIT_EXCEEDED (DEFAULT_MAX_JSON_DEPTH/BYTES)",
    ),
    "T-030": (
        "Rejeição fail-closed de chave extra fora do schema fechado de eventos e policy_version",
        "Contrato B: EVENT_ALLOWED_KEYS_BY_KIND e POLICY_VERSION",
    ),
    "T-031": (
        "Rejeição fail-closed de symlink em destino ou ancestral e fuga de allowed_root",
        "H-160 / H-169: SYMLINK_COMPONENT_REJECTED e PATH_OUTSIDE_ALLOWED_ROOT",
    ),
    "T-035": (
        "Contenção real de KernelFileLock e bloqueio fail-closed de NFS/SMB/CIFS",
        "H-143 / G3: LOCK_BUSY e NETWORK_FILESYSTEM_UNSUPPORTED_FAIL_CLOSED",
    ),
    "T-050": (
        "Bloqueio fail-closed de M4 com CONTRADICT ativo, digest adulterado ou papel indevido",
        "Contrato C / M4: compute_m4_pass e AdjudicationError",
    ),
    "T-054": (
        "Bloqueio fail-closed de ciclo em dependências e fechamento indevido de investigação",
        "Contrato B: aciclicidade de DEPENDENCY_REGISTERED e integridade de investigações",
    ),
    "T-063": (
        "Detecção de rollback de âncora abaixo da testemunha e obrigatoriedade em NCA_001_CONTROLLED",
        "G2 / G10: ANCHOR_ROLLBACK_DETECTED e WITNESS_REQUIRED_FOR_NCA001_CONTROLLED",
    ),
    "T-068": (
        "Veredito contratual TESTED_FAIL/NOT_APPROVED em modo LOCAL_DEV_ONLY sem testemunha",
        "G2 / G10: NCA001AntiRollbackGateResult sem promoção indevida",
    ),
    "T-072": (
        "Detecção fail-closed de adulteração do anchor_registry.json e entries_digest",
        "H-166: integridade Ed25519 e entries_digest no AnchorAuthorityService",
    ),
    "T-073": (
        "Limite de eventos por segmento e rejeição de truncamento/substituição abaixo da âncora",
        "P0-01: SEGMENT_EVENT_LIMIT_EXCEEDED e SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR",
    ),
    "T-080": (
        "Validação de schema fechado de journals e rejeição de variantes híbridas QUARANTINED_SUPERSEDED",
        "P1-02 / P1-03 / P1-05 / P1-07: schemas fechados de journals e quarentena",
    ),
    "T-092": (
        "Quarentena e recuperação de cauda corrompida com bloqueio de escrita enquanto PENDING",
        "H-168 / I-4: quarantine_and_recover_segment e portão PENDING fail-closed",
    ),
    "T-095": (
        "Rejeição de aprovação por principal revogado/rogue e divergência no ramo APPROVED",
        "P0-04 / H-165: APPROVED_RESUME_CURRENT_COMMITMENT_MISMATCH e assinatura Ed25519",
    ),
    "T-105": (
        "Matriz de travas G3=PARTIAL explícito sem Windows assinado e rejeição de atestação inválida",
        "G3: evaluate_platform_lock_matrix e verify_platform_attestation",
    ),
    "T-114": (
        "Verificação fail-closed de MANIFEST.sha256 e bloqueio epistêmico de promoção prematura",
        "G8: verify_v0617_sha256_manifest e NCA001SignedGateReport",
    ),
}

_PRIORITY_SET: frozenset[str] = frozenset(PRIORITY_SUITE_I_IDS)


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
) -> AdversarialCoverageReport:
    """Calcula a cobertura real fail-closed sobre os 115 casos `T-001..T-115` em tempo `O(N + R)`.

    Garante:
      - Catálogo completo com exatamente 115 IDs únicos (`T-001..T-115`) iniciados em `NOT_STARTED`.
      - Indexação `O(1)` por `test_id` sem varreduras quadráticas.
      - Rejeição fail-closed de IDs desconhecidos, duplicados ou resultados fora de contrato.
      - Casos não executados permanecem explicitamente em `NOT_STARTED` (zero falsos positivos).
      - Digest determinístico `report_sha256` sobre o payload canônico.
    """
    source_catalog = ADVERSARIAL_CATALOG if catalog is None else catalog
    _validate_catalog_mapping(source_catalog)

    if not isinstance(epistemic_boundary, str) or not epistemic_boundary.strip():
        raise IntegrityError("INVALID_ADVERSARIAL_EPISTEMIC_BOUNDARY")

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

    unsigned_payload = {
        "schema": ADVERSARIAL_CATALOG_SCHEMA,
        "policy_version": POLICY_VERSION,
        "total_catalog_cases": ADVERSARIAL_CATALOG_TOTAL_CASES,
        "executed_real_count": executed_real_count,
        "tested_pass_count": len(passed_list),
        "tested_fail_count": len(failed_list),
        "blocked_count": len(blocked_list),
        "not_started_count": len(not_started_list),
        "priority_total_count": priority_total,
        "priority_pass_count": priority_pass,
        "passed_ids": passed_list,
        "failed_ids": failed_list,
        "blocked_ids": blocked_list,
        "not_started_ids": not_started_list,
        "results_by_id": {tid: results_by_id[tid].value for tid in ADVERSARIAL_CATALOG_IDS},
        "coverage_ratio": coverage_ratio,
        "epistemic_boundary": epistemic_boundary,
    }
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
    )


__all__ = [
    "ADVERSARIAL_CATALOG",
    "ADVERSARIAL_CATALOG_IDS",
    "ADVERSARIAL_CATALOG_SCHEMA",
    "ADVERSARIAL_CATALOG_TOTAL_CASES",
    "ADVERSARIAL_DEFAULT_EPISTEMIC_BOUNDARY",
    "COMPLEMENTARY_BOUNDARY_IDS",
    "PRIORITY_SUITE_I_IDS",
    "SUITE_I_IMPLEMENTED_IDS",
    "AdversarialCoverageReport",
    "AdversarialExecutionResult",
    "AdversarialTestCase",
    "AdversarialTestState",
    "build_adversarial_catalog",
    "evaluate_adversarial_coverage",
    "get_adversarial_test_case",
]
