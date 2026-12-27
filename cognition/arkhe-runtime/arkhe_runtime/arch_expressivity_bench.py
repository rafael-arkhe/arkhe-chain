"""Portão ARCH-G2: Composição de Permutações em $S_5$ e Fronteira Negativa Fail-Closed.

Define o contrato imutável e o motor determinístico de falsificação arquitetural L2:
- `PermutationCompositionSuite` e `PermutationCompositionReport`: gera instâncias
  determinísticas por seed de composição algébrica no grupo simétrico não solúvel $S_5$
  para comprimentos crescentes $L \\in \\{4, 8, 16, 32\\}$ e avalia qualquer preditor L2
  via `Callable[[Sequence[tuple[int, ...]]], tuple[int, ...]]`.
- `NegativeBoundaryCase` e `NegativeBoundaryBenchmarkReport`: evidência estruturada e
  vinculada por digest do que a arquitetura explicitamente **não** resolve.
- Verificadores fail-closed e códigos `REASON_ARCH_G2_*` para integração com
  `PretrainingPromotionGate` e `PretrainingModelRegistry`.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import random
import warnings
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, fields, is_dataclass
from typing import Any

from arkhe_runtime.eval_receipt import canonical_json_bytes, normalize_canonical_float

ARCH_G2_CONTRACT_VERSION = "arkhe.arch-g2.s5-negative-boundary.v1"
ARCH_G2_GROUP_NAME = "S5"
ARCH_G2_REQUIRED_LENGTHS: tuple[int, ...] = (4, 8, 16, 32)
ARCH_G2_MIN_THRESHOLD = 0.5
ARCH_G2_DEFAULT_THRESHOLD = 0.95
ARCH_G2_DEFAULT_INSTANCES_PER_LENGTH = 16

S5_DEGREE = 5
S5_IDENTITY: tuple[int, ...] = (0, 1, 2, 3, 4)

PERMUTATION_COMPOSITION_REPORT_DOMAIN = b"ARKHE:ARCH_G2:PERMUTATION_COMPOSITION_REPORT:v1\x00"
NEGATIVE_BOUNDARY_REPORT_DOMAIN = b"ARKHE:ARCH_G2:NEGATIVE_BOUNDARY_REPORT:v1\x00"

EXPRESSIVITY_CLASS_TC0 = "TC0"
EXPRESSIVITY_CLASS_TC0_SSM_LINEAR = "TC0_SSM_LINEAR"
EXPRESSIVITY_CLASS_NC1 = "NC1"
EXPRESSIVITY_CLASS_HYBRID_EXPLICIT_STATE = "HYBRID_EXPLICIT_STATE"
ALLOWED_EXPRESSIVITY_CLASSES: frozenset[str] = frozenset(
    {
        EXPRESSIVITY_CLASS_TC0,
        EXPRESSIVITY_CLASS_TC0_SSM_LINEAR,
        EXPRESSIVITY_CLASS_NC1,
        EXPRESSIVITY_CLASS_HYBRID_EXPLICIT_STATE,
    }
)
TC0_EXPRESSIVITY_CLASSES: frozenset[str] = frozenset(
    {
        EXPRESSIVITY_CLASS_TC0,
        EXPRESSIVITY_CLASS_TC0_SSM_LINEAR,
    }
)
SUB_NC1_TC0_CLASSES: frozenset[str] = TC0_EXPRESSIVITY_CLASSES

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
REASON_ARCH_G2_DUPLICATE_CONTRACT = "ARCH_G2_DUPLICATE_CONTRACT"

ARCH_G2_CANONICAL_BUNDLE_FIELDS: tuple[str, ...] = (
    "permutation_composition_status",
    "permutation_composition_digest",
    "negative_boundary_digest",
)
ARCH_G2_DEPRECATED_LEGACY_BUNDLE_FIELDS: tuple[str, ...] = (
    "s5_permutation_verdict",
    "out_of_class_declared",
    "negative_boundary_cases",
)

PermutationPredictor = Callable[[Sequence[tuple[int, ...]]], tuple[int, ...]]


class ArchExpressivityBenchError(ValueError):
    """Erro fail-closed do benchmark de expressividade e fronteira negativa (ARCH-G2)."""

    def __init__(self, message: str, *, reason: str = REASON_ARCH_G2_INVALID_REPORT) -> None:
        super().__init__(message)
        self.reason = reason


def _sha256_domain(domain: bytes, payload: Mapping[str, Any]) -> str:
    return hashlib.sha256(domain + canonical_json_bytes(payload)).hexdigest()


def _normalize_sha256_hex(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 64 or cleaned == "0" * 64:
        return None
    if not all(ch in "0123456789abcdef" for ch in cleaned):
        return None
    return cleaned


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


def is_valid_s5_permutation(perm: Any) -> bool:
    """Verifica se `perm` representa uma bijeção válida em $S_5$ sobre `{0, 1, 2, 3, 4}`."""
    if not isinstance(perm, (tuple, list)) or len(perm) != S5_DEGREE:
        return False
    seen: set[int] = set()
    for elem in perm:
        if isinstance(elem, bool) or not isinstance(elem, int):
            return False
        if elem < 0 or elem >= S5_DEGREE or elem in seen:
            return False
        seen.add(elem)
    return len(seen) == S5_DEGREE


def compose_s5(first: Sequence[int], second: Sequence[int]) -> tuple[int, ...]:
    """Compõe duas permutações de $S_5$ da esquerda para a direita (`first` seguido de `second`)."""
    if not is_valid_s5_permutation(first) or not is_valid_s5_permutation(second):
        raise ArchExpressivityBenchError(
            "ARCH-G2: compose_s5 exige permutações válidas de S5.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )
    return tuple(second[first[i]] for i in range(S5_DEGREE))


def compose_s5_sequence(permutations: Sequence[Sequence[int]]) -> tuple[int, ...]:
    """Compõe uma sequência finita de elementos de $S_5$ da esquerda para a direita."""
    acc = S5_IDENTITY
    for perm in permutations:
        acc = compose_s5(acc, perm)
    return acc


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
        if isinstance(self.seed, bool) or not isinstance(self.seed, int):
            raise ArchExpressivityBenchError(
                "ARCH-G2: seed deve ser inteiro.",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )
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


class PermutationCompositionSuite:
    """Suíte determinística de composição de permutações no grupo não solúvel $S_5$."""

    def __init__(
        self,
        *,
        seed: int = 42,
        lengths: Sequence[int] = ARCH_G2_REQUIRED_LENGTHS,
        instances_per_length: int = ARCH_G2_DEFAULT_INSTANCES_PER_LENGTH,
        threshold: float = ARCH_G2_DEFAULT_THRESHOLD,
    ) -> None:
        if isinstance(seed, bool) or not isinstance(seed, int):
            raise ArchExpressivityBenchError(
                "ARCH-G2: seed deve ser inteiro.",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )
        if (
            isinstance(instances_per_length, bool)
            or not isinstance(instances_per_length, int)
            or instances_per_length < 1
        ):
            raise ArchExpressivityBenchError(
                "ARCH-G2: instances_per_length deve ser inteiro >= 1.",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )
        norm_threshold = _normalize_accuracy(threshold, field_name="threshold")
        if norm_threshold < ARCH_G2_MIN_THRESHOLD:
            raise ArchExpressivityBenchError(
                f"ARCH-G2: threshold deve ser >= {ARCH_G2_MIN_THRESHOLD}; recebido {norm_threshold!r}.",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )

        clean_lengths: list[int] = []
        for raw_len in lengths:
            if isinstance(raw_len, bool) or not isinstance(raw_len, int) or raw_len < 1:
                raise ArchExpressivityBenchError(
                    f"ARCH-G2: comprimento inválido na suíte S5: {raw_len!r}.",
                    reason=REASON_ARCH_G2_INVALID_REPORT,
                )
            if raw_len not in clean_lengths:
                clean_lengths.append(raw_len)
        if not set(ARCH_G2_REQUIRED_LENGTHS).issubset(clean_lengths):
            raise ArchExpressivityBenchError(
                f"ARCH-G2: lengths deve cobrir {ARCH_G2_REQUIRED_LENGTHS}; recebido {tuple(clean_lengths)}.",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )

        self._seed = seed
        self._lengths = tuple(sorted(clean_lengths))
        self._instances_per_length = instances_per_length
        self._threshold = norm_threshold

    @property
    def seed(self) -> int:
        return self._seed

    @property
    def lengths(self) -> tuple[int, ...]:
        return self._lengths

    @property
    def instances_per_length(self) -> int:
        return self._instances_per_length

    @property
    def threshold(self) -> float:
        return self._threshold

    def generate_instances(
        self,
        length: int,
    ) -> tuple[tuple[tuple[tuple[int, ...], ...], tuple[int, ...]], ...]:
        """Gera instâncias determinísticas `(sequência_S5, produto_esperado)` para um comprimento `L`."""
        if isinstance(length, bool) or not isinstance(length, int) or length < 1:
            raise ArchExpressivityBenchError(
                f"ARCH-G2: comprimento inválido para geração de instâncias S5: {length!r}.",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )
        seed_material = hashlib.sha256(
            f"ARKHE:ARCH_G2:S5_INSTANCES:{self._seed}:{length}".encode()
        ).digest()
        rng = random.Random(int.from_bytes(seed_material, "big"))
        instances: list[tuple[tuple[tuple[int, ...], ...], tuple[int, ...]]] = []
        for _ in range(self._instances_per_length):
            seq: list[tuple[int, ...]] = []
            for _ in range(length):
                elem = list(S5_IDENTITY)
                rng.shuffle(elem)
                seq.append(tuple(elem))
            seq_tuple = tuple(seq)
            instances.append((seq_tuple, compose_s5_sequence(seq_tuple)))
        return tuple(instances)

    def evaluate(self, predictor: PermutationPredictor) -> PermutationCompositionReport:
        """Avalia um preditor L2 na composição de $S_5$ e emite `PermutationCompositionReport` canônico."""
        if not callable(predictor):
            raise ArchExpressivityBenchError(
                "ARCH-G2: predictor deve ser Callable[[Sequence[tuple[int, ...]]], tuple[int, ...]].",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )
        accuracy_by_length: dict[int, float] = {}
        for length in self._lengths:
            instances = self.generate_instances(length)
            correct = 0
            for seq, expected in instances:
                try:
                    predicted = predictor(seq)
                except Exception:
                    continue
                if is_valid_s5_permutation(predicted) and tuple(predicted) == expected:
                    correct += 1
            accuracy_by_length[length] = normalize_canonical_float(correct / len(instances))

        passed = all(accuracy_by_length[length] >= self._threshold for length in self._lengths)
        declared_status = PERMUTATION_STATUS_IN_CLASS if passed else PERMUTATION_STATUS_OUT_OF_CLASS
        draft = PermutationCompositionReport(
            seed=self._seed,
            group_name=ARCH_G2_GROUP_NAME,
            lengths=self._lengths,
            accuracy_by_length=accuracy_by_length,
            threshold=self._threshold,
            passed=passed,
            declared_status=declared_status,
            report_digest="0" * 64,
        )
        return PermutationCompositionReport(
            seed=draft.seed,
            group_name=draft.group_name,
            lengths=draft.lengths,
            accuracy_by_length=draft.accuracy_by_length,
            threshold=draft.threshold,
            passed=draft.passed,
            declared_status=draft.declared_status,
            report_digest=draft.compute_digest(),
        )


def build_negative_boundary_report(
    cases: Sequence[NegativeBoundaryCase],
    *,
    require_confirmed_failure: bool = True,
) -> NegativeBoundaryBenchmarkReport:
    """Constrói e valida um `NegativeBoundaryBenchmarkReport` com digest SHA-256 canônico."""
    if not isinstance(cases, Sequence) or isinstance(cases, (str, bytes)):
        raise ArchExpressivityBenchError(
            "ARCH-G2: cases deve ser sequência de NegativeBoundaryCase.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )
    case_tuple = tuple(cases)
    draft = NegativeBoundaryBenchmarkReport(cases=case_tuple, report_digest="0" * 64)
    report = NegativeBoundaryBenchmarkReport(
        cases=case_tuple,
        report_digest=draft.compute_digest(),
    )
    verify_negative_boundary_report(report, require_confirmed_failure=require_confirmed_failure)
    return report


def verify_permutation_composition_report(report: PermutationCompositionReport) -> str:
    """Verifica em modo fail-closed estrutura, consistência e digest de `PermutationCompositionReport`."""
    if not isinstance(report, PermutationCompositionReport):
        raise ArchExpressivityBenchError(
            "ARCH-G2: relatório de composição de permutação inválido.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )
    if str(report.group_name).strip().upper() != ARCH_G2_GROUP_NAME:
        raise ArchExpressivityBenchError(
            f"ARCH-G2: group_name deve ser '{ARCH_G2_GROUP_NAME}'; recebido {report.group_name!r}.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )
    if isinstance(report.seed, bool) or not isinstance(report.seed, int):
        raise ArchExpressivityBenchError(
            "ARCH-G2: seed deve ser inteiro.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )
    if not isinstance(report.lengths, Sequence) or isinstance(report.lengths, (str, bytes)):
        raise ArchExpressivityBenchError(
            "ARCH-G2: lengths deve ser sequência de inteiros positivos.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )
    norm_lengths: list[int] = []
    seen_lengths: set[int] = set()
    for raw_len in report.lengths:
        if isinstance(raw_len, bool) or not isinstance(raw_len, int) or raw_len < 1:
            raise ArchExpressivityBenchError(
                f"ARCH-G2: comprimento inválido em report.lengths: {raw_len!r}.",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )
        if raw_len in seen_lengths:
            raise ArchExpressivityBenchError(
                f"ARCH-G2: comprimento duplicado em report.lengths: L={raw_len}.",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )
        seen_lengths.add(raw_len)
        norm_lengths.append(raw_len)
    if not set(ARCH_G2_REQUIRED_LENGTHS).issubset(seen_lengths):
        raise ArchExpressivityBenchError(
            f"ARCH-G2: lengths deve cobrir {ARCH_G2_REQUIRED_LENGTHS}; recebido {tuple(norm_lengths)}.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )
    if not isinstance(report.accuracy_by_length, Mapping):
        raise ArchExpressivityBenchError(
            "ARCH-G2: accuracy_by_length deve ser mapeamento comprimento -> acurácia.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )
    threshold = _normalize_accuracy(report.threshold, field_name="threshold")
    if threshold < ARCH_G2_MIN_THRESHOLD:
        raise ArchExpressivityBenchError(
            f"ARCH-G2: threshold deve ser >= {ARCH_G2_MIN_THRESHOLD}; recebido {threshold!r}.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )

    parsed_acc: dict[int, float] = {}
    for raw_len, raw_acc in report.accuracy_by_length.items():
        if isinstance(raw_len, bool) or not isinstance(raw_len, int):
            raise ArchExpressivityBenchError(
                f"ARCH-G2: chave de comprimento inválida em accuracy_by_length: {raw_len!r}.",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )
        parsed_acc[raw_len] = _normalize_accuracy(
            raw_acc,
            field_name=f"accuracy_by_length[{raw_len}]",
        )
    if set(parsed_acc.keys()) != seen_lengths:
        missing_lengths = sorted(seen_lengths - parsed_acc.keys())
        if missing_lengths:
            raise ArchExpressivityBenchError(
                f"ARCH-G2: accuracy_by_length omite comprimento(s) obrigatório(s): {missing_lengths}.",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )
        extra_lengths = sorted(parsed_acc.keys() - seen_lengths)
        raise ArchExpressivityBenchError(
            f"ARCH-G2: accuracy_by_length contém chave(s) extra(s) fora de report.lengths: {extra_lengths}.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )

    expected_passed = all(parsed_acc[length] >= threshold for length in norm_lengths)
    if not isinstance(report.passed, bool) or report.passed is not expected_passed:
        raise ArchExpressivityBenchError(
            "ARCH-G2: campo `passed` diverge das acurácias medidas frente ao threshold.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )
    expected_status = (
        PERMUTATION_STATUS_IN_CLASS if expected_passed else PERMUTATION_STATUS_OUT_OF_CLASS
    )
    actual_status = (
        report.declared_status.strip().upper() if isinstance(report.declared_status, str) else ""
    )
    if actual_status != expected_status:
        raise ArchExpressivityBenchError(
            f"ARCH-G2: declared_status ({actual_status!r}) inconsistente com resultado S5 ({expected_status!r}).",
            reason=REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS,
        )

    norm_digest = _normalize_sha256_hex(report.report_digest)
    if norm_digest is None:
        raise ArchExpressivityBenchError(
            "ARCH-G2: report_digest ausente ou inválido em PermutationCompositionReport.",
            reason=REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE,
        )
    recomputed = report.compute_digest()
    if not hmac.compare_digest(norm_digest, recomputed):
        raise ArchExpressivityBenchError(
            "ARCH-G2: report_digest adulterado em PermutationCompositionReport.",
            reason=REASON_ARCH_G2_DIGEST_MISMATCH,
        )
    return recomputed


def verify_negative_boundary_report(
    report: NegativeBoundaryBenchmarkReport,
    *,
    require_confirmed_failure: bool = True,
) -> str:
    """Verifica em modo fail-closed estrutura, fronteira negativa falsificada e digest."""
    if not isinstance(report, NegativeBoundaryBenchmarkReport):
        raise ArchExpressivityBenchError(
            "ARCH-G2: NegativeBoundaryBenchmarkReport inválido.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )
    if not isinstance(report.cases, Sequence) or isinstance(report.cases, (str, bytes)):
        raise ArchExpressivityBenchError(
            "ARCH-G2: cases deve ser sequência de NegativeBoundaryCase.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )
    if not report.cases:
        raise ArchExpressivityBenchError(
            "ARCH-G2: NegativeBoundaryBenchmarkReport não pode ter lista vazia de casos.",
            reason=REASON_ARCH_G2_EMPTY_NEGATIVE_BOUNDARY,
        )

    confirmed_failures = 0
    seen_problem_classes: set[str] = set()
    for idx, case in enumerate(report.cases):
        if not isinstance(case, NegativeBoundaryCase):
            raise ArchExpressivityBenchError(
                f"ARCH-G2: cases[{idx}] deve ser instância de NegativeBoundaryCase.",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )
        if not isinstance(case.problem_class, str) or not case.problem_class.strip():
            raise ArchExpressivityBenchError(
                f"ARCH-G2: cases[{idx}].problem_class deve ser string não vazia.",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )
        norm_problem_class = case.problem_class.strip().lower()
        if norm_problem_class in seen_problem_classes:
            raise ArchExpressivityBenchError(
                f"ARCH-G2: cases[{idx}].problem_class duplicado: {case.problem_class!r}.",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )
        seen_problem_classes.add(norm_problem_class)
        if (
            not isinstance(case.theoretical_class_required, str)
            or not case.theoretical_class_required.strip()
        ):
            raise ArchExpressivityBenchError(
                f"ARCH-G2: cases[{idx}].theoretical_class_required deve ser string não vazia.",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )
        obs = _normalize_accuracy(
            case.observed_accuracy, field_name=f"cases[{idx}].observed_accuracy"
        )
        max_exp = _normalize_accuracy(
            case.max_expected_accuracy,
            field_name=f"cases[{idx}].max_expected_accuracy",
        )
        if not isinstance(case.confirmed_failure, bool):
            raise ArchExpressivityBenchError(
                f"ARCH-G2: cases[{idx}].confirmed_failure deve ser bool.",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )
        if case.confirmed_failure:
            if obs > max_exp or obs >= 1.0:
                raise ArchExpressivityBenchError(
                    f"ARCH-G2: cases[{idx}] declara confirmed_failure=True mas observed_accuracy={obs} "
                    f"excede max_expected_accuracy={max_exp} ou atinge 1.0.",
                    reason=REASON_ARCH_G2_INVALID_REPORT,
                )
            confirmed_failures += 1

    if require_confirmed_failure and confirmed_failures < 1:
        raise ArchExpressivityBenchError(
            "ARCH-G2: NegativeBoundaryBenchmarkReport exige ao menos uma fronteira negativa "
            "falsificada (confirmed_failure=True).",
            reason=REASON_ARCH_G2_EMPTY_NEGATIVE_BOUNDARY,
        )

    norm_digest = _normalize_sha256_hex(report.report_digest)
    if norm_digest is None:
        raise ArchExpressivityBenchError(
            "ARCH-G2: report_digest ausente ou inválido em NegativeBoundaryBenchmarkReport.",
            reason=REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE,
        )
    recomputed = report.compute_digest()
    if not hmac.compare_digest(norm_digest, recomputed):
        raise ArchExpressivityBenchError(
            "ARCH-G2: report_digest adulterado em NegativeBoundaryBenchmarkReport.",
            reason=REASON_ARCH_G2_DIGEST_MISMATCH,
        )
    return recomputed


@dataclass(frozen=True)
class ArchG2CanonicalEvidence:
    """Representação canônica única de evidência ARCH-G2 (composição S5 + fronteira negativa)."""

    permutation_composition_status: str
    permutation_composition_digest: str
    negative_boundary_digest: str
    permutation_composition_report: PermutationCompositionReport | None = None
    negative_boundary_report: NegativeBoundaryBenchmarkReport | None = None

    @classmethod
    def from_reports(
        cls,
        permutation_report: PermutationCompositionReport,
        negative_boundary_report: NegativeBoundaryBenchmarkReport,
        *,
        require_confirmed_failure: bool = True,
    ) -> ArchG2CanonicalEvidence:
        """Constrói evidência ARCH-G2 canônica a partir dos relatórios verificados em modo fail-closed."""
        perm_digest = verify_permutation_composition_report(permutation_report)
        neg_digest = verify_negative_boundary_report(
            negative_boundary_report,
            require_confirmed_failure=require_confirmed_failure,
        )
        return cls(
            permutation_composition_status=permutation_report.declared_status.strip().upper(),
            permutation_composition_digest=perm_digest,
            negative_boundary_digest=neg_digest,
            permutation_composition_report=permutation_report,
            negative_boundary_report=negative_boundary_report,
        )

    def bundle_fields(self) -> dict[str, str]:
        """Retorna exatamente os campos canônicos ARCH-G2 aceitos pelo `PretrainingPromotionBundle`."""
        return {
            "permutation_composition_status": self.permutation_composition_status,
            "permutation_composition_digest": self.permutation_composition_digest,
            "negative_boundary_digest": self.negative_boundary_digest,
        }


def verify_single_arch_g2_bundle_contract(bundle_type_or_instance: Any) -> tuple[str, ...]:
    """Valida em modo fail-closed que o bundle expõe apenas uma fonte de verdade ARCH-G2."""
    if not is_dataclass(bundle_type_or_instance):
        raise ArchExpressivityBenchError(
            "ARCH-G2: bundle deve ser dataclass para validação de contrato único.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )
    field_names = {f.name for f in fields(bundle_type_or_instance)}
    missing_canonical = [
        name for name in ARCH_G2_CANONICAL_BUNDLE_FIELDS if name not in field_names
    ]
    if missing_canonical:
        raise ArchExpressivityBenchError(
            f"ARCH-G2: bundle omite campos canônicos obrigatórios: {tuple(missing_canonical)}.",
            reason=REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE,
        )
    duplicate_legacy = [
        name for name in ARCH_G2_DEPRECATED_LEGACY_BUNDLE_FIELDS if name in field_names
    ]
    if duplicate_legacy:
        raise ArchExpressivityBenchError(
            "ARCH-G2: contrato duplicado detectado no bundle; remova os campos legados "
            f"{tuple(duplicate_legacy)} e mantenha apenas {ARCH_G2_CANONICAL_BUNDLE_FIELDS}.",
            reason=REASON_ARCH_G2_DUPLICATE_CONTRACT,
        )
    return ARCH_G2_CANONICAL_BUNDLE_FIELDS


def adapt_legacy_s5_verdict_to_report(
    verdict: Any,
    *,
    out_of_class_declared: bool | None = None,
    emit_warning: bool = True,
) -> PermutationCompositionReport:
    """Adaptador explícito de depreciação: converte `S5PermutationVerdict` legado para `PermutationCompositionReport`."""
    if emit_warning:
        warnings.warn(
            "S5PermutationVerdict (agi_eval_protocol) está depreciado; use "
            "arch_expressivity_bench.PermutationCompositionReport como contrato canônico ARCH-G2.",
            DeprecationWarning,
            stacklevel=2,
        )
    if verdict is None:
        raise ArchExpressivityBenchError(
            "ARCH-G2: s5_permutation_verdict ausente no veredito F2 legado.",
            reason=REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE,
        )
    required_attrs = (
        "status",
        "out_of_class_declared",
        "seed",
        "chain_lengths",
        "total_cases",
        "passed_cases",
        "failed_cases",
        "exact_match_rate",
        "cases_digest",
        "evidence_digest",
        "compute_digest",
    )
    if not all(hasattr(verdict, attr) for attr in required_attrs):
        raise ArchExpressivityBenchError(
            "ARCH-G2: objeto s5_permutation_verdict legado inválido.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )

    raw_status = verdict.status
    status_str = (
        str(raw_status.value).strip().upper()
        if hasattr(raw_status, "value")
        else str(raw_status).strip().upper()
    )
    if status_str not in {"PASSED", "OUT_OF_CLASS", "FAILED"}:
        raise ArchExpressivityBenchError(
            f"ARCH-G2: status S5 legado inválido: {raw_status!r}.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )
    if isinstance(verdict.seed, bool) or not isinstance(verdict.seed, int):
        raise ArchExpressivityBenchError(
            "ARCH-G2: seed inválido em s5_permutation_verdict legado.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )
    if (
        not isinstance(verdict.chain_lengths, (tuple, list))
        or not verdict.chain_lengths
        or any(
            isinstance(length, bool) or not isinstance(length, int) or length < 2
            for length in verdict.chain_lengths
        )
    ):
        raise ArchExpressivityBenchError(
            "ARCH-G2: chain_lengths inválido em s5_permutation_verdict legado.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )
    if (
        isinstance(verdict.total_cases, bool)
        or not isinstance(verdict.total_cases, int)
        or verdict.total_cases < 1
        or isinstance(verdict.passed_cases, bool)
        or not isinstance(verdict.passed_cases, int)
        or verdict.passed_cases < 0
        or isinstance(verdict.failed_cases, bool)
        or not isinstance(verdict.failed_cases, int)
        or verdict.failed_cases < 0
        or verdict.passed_cases + verdict.failed_cases != verdict.total_cases
    ):
        raise ArchExpressivityBenchError(
            "ARCH-G2: contagem de casos inválida em s5_permutation_verdict legado.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )

    rate = _normalize_accuracy(verdict.exact_match_rate, field_name="exact_match_rate")
    expected_rate = float(verdict.passed_cases) / float(verdict.total_cases)
    if abs(rate - expected_rate) > 1e-6:
        raise ArchExpressivityBenchError(
            "ARCH-G2: exact_match_rate diverge de passed_cases/total_cases no veredito S5 legado.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )
    if _normalize_sha256_hex(verdict.cases_digest) is None:
        raise ArchExpressivityBenchError(
            "ARCH-G2: cases_digest inválido em s5_permutation_verdict legado.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )
    norm_evidence = _normalize_sha256_hex(verdict.evidence_digest)
    if norm_evidence is None:
        raise ArchExpressivityBenchError(
            "ARCH-G2: evidence_digest ausente ou inválido em s5_permutation_verdict legado.",
            reason=REASON_ARCH_G2_DIGEST_MISMATCH,
        )
    try:
        recomputed = str(verdict.compute_digest()).strip().lower()
    except Exception as exc:
        raise ArchExpressivityBenchError(
            f"ARCH-G2: falha ao recomputar digest de s5_permutation_verdict legado: {exc}",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        ) from exc
    if not hmac.compare_digest(norm_evidence, recomputed):
        raise ArchExpressivityBenchError(
            "ARCH-G2: evidence_digest adulterado em s5_permutation_verdict legado.",
            reason=REASON_ARCH_G2_DIGEST_MISMATCH,
        )

    verdict_ooc = bool(verdict.out_of_class_declared)
    if out_of_class_declared is not None and bool(out_of_class_declared) != verdict_ooc:
        raise ArchExpressivityBenchError(
            "ARCH-G2: out_of_class_declared diverge entre BatteryVerdict e s5_permutation_verdict.",
            reason=REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS,
        )
    if status_str == "FAILED":
        raise ArchExpressivityBenchError(
            "ARCH-G2: veredito S5 legado com falha sem declaração explícita de OUT_OF_CLASS.",
            reason=REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS,
        )
    if status_str == "OUT_OF_CLASS" and not verdict_ooc:
        raise ArchExpressivityBenchError(
            "ARCH-G2: status OUT_OF_CLASS exige out_of_class_declared=True.",
            reason=REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS,
        )
    if status_str == "PASSED" and verdict.failed_cases > 0:
        raise ArchExpressivityBenchError(
            "ARCH-G2: status PASSED inconsistente com failed_cases > 0.",
            reason=REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS,
        )
    if verdict.failed_cases > 0 and (status_str != "OUT_OF_CLASS" or not verdict_ooc):
        raise ArchExpressivityBenchError(
            "ARCH-G2: falha S5 exige status OUT_OF_CLASS e out_of_class_declared=True.",
            reason=REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS,
        )

    passed = status_str == "PASSED"
    lengths = tuple(sorted(set(ARCH_G2_REQUIRED_LENGTHS) | {int(x) for x in verdict.chain_lengths}))
    accuracy_by_length = {length: rate for length in lengths}
    if passed:
        threshold = (
            min(ARCH_G2_DEFAULT_THRESHOLD, rate) if rate > 0.0 else ARCH_G2_DEFAULT_THRESHOLD
        )
        declared_status = PERMUTATION_STATUS_IN_CLASS
    else:
        threshold = 1.0 if rate >= ARCH_G2_DEFAULT_THRESHOLD else ARCH_G2_DEFAULT_THRESHOLD
        declared_status = PERMUTATION_STATUS_OUT_OF_CLASS

    draft = PermutationCompositionReport(
        seed=int(verdict.seed),
        group_name=ARCH_G2_GROUP_NAME,
        lengths=lengths,
        accuracy_by_length=accuracy_by_length,
        threshold=threshold,
        passed=passed,
        declared_status=declared_status,
        report_digest="0" * 64,
    )
    report = PermutationCompositionReport(
        seed=draft.seed,
        group_name=draft.group_name,
        lengths=draft.lengths,
        accuracy_by_length=draft.accuracy_by_length,
        threshold=draft.threshold,
        passed=draft.passed,
        declared_status=draft.declared_status,
        report_digest=draft.compute_digest(),
    )
    verify_permutation_composition_report(report)
    return report


def adapt_legacy_negative_boundary_cases_to_report(
    cases: Sequence[Any],
    *,
    emit_warning: bool = True,
) -> NegativeBoundaryBenchmarkReport:
    """Adaptador explícito de depreciação: converte `agi_eval_protocol.NegativeBoundaryCase` para `NegativeBoundaryBenchmarkReport`.

    Contrato fail-closed (ARCH-G2):
    - Nunca reescrever `expected_upper_bound` (ex.: proibida inflação via `max(obs, exp_upper)`)
      nem forçar `confirmed_failure=True` quando `observed_accuracy > expected_upper_bound`.
    - Qualquer caso legado com `observed_accuracy > expected_upper_bound` representa fronteira
      negativa contraditória e deve falhar fechado levantando `ArchExpressivityBenchError` com
      `reason=REASON_ARCH_G2_INVALID_REPORT`.
    - Casos válidos preservam `max_expected_accuracy=expected_upper_bound` sem mutação ao
      instanciar o `NegativeBoundaryCase` canônico.
    """
    if emit_warning:
        warnings.warn(
            "agi_eval_protocol.NegativeBoundaryCase está depreciado; use "
            "arch_expressivity_bench.NegativeBoundaryCase e NegativeBoundaryBenchmarkReport.",
            DeprecationWarning,
            stacklevel=2,
        )
    if not isinstance(cases, Sequence) or isinstance(cases, (str, bytes)):
        raise ArchExpressivityBenchError(
            "ARCH-G2: negative_boundary_cases legado deve ser sequência.",
            reason=REASON_ARCH_G2_INVALID_REPORT,
        )
    if not cases:
        raise ArchExpressivityBenchError(
            "ARCH-G2: negative_boundary_cases legado não pode estar vazio.",
            reason=REASON_ARCH_G2_EMPTY_NEGATIVE_BOUNDARY,
        )

    seen_ids: set[str] = set()
    adapted: list[NegativeBoundaryCase] = []
    for idx, case in enumerate(cases):
        if isinstance(case, NegativeBoundaryCase):
            adapted.append(case)
            continue
        required_attrs = (
            "case_id",
            "task_family",
            "failure_mode",
            "observed_accuracy",
            "expected_upper_bound",
            "evidence_digest",
            "compute_digest",
        )
        if not all(hasattr(case, attr) for attr in required_attrs):
            raise ArchExpressivityBenchError(
                f"ARCH-G2: negative_boundary_cases[{idx}] legado inválido.",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )
        clean_id = case.case_id.strip() if isinstance(case.case_id, str) else ""
        clean_family = case.task_family.strip() if isinstance(case.task_family, str) else ""
        clean_mode = case.failure_mode.strip() if isinstance(case.failure_mode, str) else ""
        if not clean_id or not clean_family or not clean_mode or clean_id in seen_ids:
            raise ArchExpressivityBenchError(
                f"ARCH-G2: metadados inválidos ou case_id duplicado em negative_boundary_cases[{idx}].",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )
        seen_ids.add(clean_id)
        obs = _normalize_accuracy(
            case.observed_accuracy,
            field_name=f"negative_boundary_cases[{idx}].observed_accuracy",
        )
        if obs >= 1.0:
            raise ArchExpressivityBenchError(
                f"ARCH-G2: observed_accuracy deve ser < 1.0 em negative_boundary_cases[{idx}].",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )
        exp_upper = _normalize_accuracy(
            case.expected_upper_bound,
            field_name=f"negative_boundary_cases[{idx}].expected_upper_bound",
        )
        norm_digest = _normalize_sha256_hex(case.evidence_digest)
        if norm_digest is None:
            raise ArchExpressivityBenchError(
                f"ARCH-G2: evidence_digest ausente ou inválido em negative_boundary_cases[{idx}].",
                reason=REASON_ARCH_G2_DIGEST_MISMATCH,
            )
        try:
            recomputed = str(case.compute_digest()).strip().lower()
        except Exception as exc:
            raise ArchExpressivityBenchError(
                f"ARCH-G2: falha ao recomputar digest de negative_boundary_cases[{idx}]: {exc}",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            ) from exc
        if not hmac.compare_digest(norm_digest, recomputed):
            raise ArchExpressivityBenchError(
                f"ARCH-G2: evidence_digest adulterado em negative_boundary_cases[{idx}].",
                reason=REASON_ARCH_G2_DIGEST_MISMATCH,
            )
        if obs > exp_upper:
            raise ArchExpressivityBenchError(
                f"ARCH-G2: observed_accuracy={obs} excede expected_upper_bound={exp_upper} "
                f"em negative_boundary_cases[{idx}]; fronteira negativa contraditória.",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )
        adapted.append(
            NegativeBoundaryCase(
                problem_class=f"{clean_family}:{clean_id}",
                theoretical_class_required=EXPRESSIVITY_CLASS_NC1,
                observed_accuracy=obs,
                max_expected_accuracy=exp_upper,
                confirmed_failure=True,
            )
        )

    return build_negative_boundary_report(tuple(adapted), require_confirmed_failure=True)


def adapt_f2_battery_verdict_to_arch_g2(
    f2_verdict: Any,
    *,
    emit_warning: bool = True,
) -> ArchG2CanonicalEvidence:
    """Adaptador explícito de depreciação para extrair `ArchG2CanonicalEvidence` de um `BatteryVerdict` F2."""
    if emit_warning:
        warnings.warn(
            "Extração de campos ARCH-G2 legados de BatteryVerdict F2 está depreciada; forneça "
            "PermutationCompositionReport e NegativeBoundaryBenchmarkReport canônicos de "
            "arch_expressivity_bench.",
            DeprecationWarning,
            stacklevel=2,
        )
    if f2_verdict is None:
        raise ArchExpressivityBenchError(
            "ARCH-G2: f2_verdict ausente para adaptação ARCH-G2.",
            reason=REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE,
        )
    s5_verdict = getattr(f2_verdict, "s5_permutation_verdict", None)
    out_of_class = bool(getattr(f2_verdict, "out_of_class_declared", False))
    neg_cases = getattr(f2_verdict, "negative_boundary_cases", ())

    perm_report = adapt_legacy_s5_verdict_to_report(
        s5_verdict,
        out_of_class_declared=out_of_class,
        emit_warning=False,
    )
    neg_report = adapt_legacy_negative_boundary_cases_to_report(
        neg_cases,
        emit_warning=False,
    )
    return ArchG2CanonicalEvidence.from_reports(
        perm_report,
        neg_report,
        require_confirmed_failure=True,
    )


__all__ = [
    "ALLOWED_EXPRESSIVITY_CLASSES",
    "ALLOWED_PERMUTATION_DECLARED_STATUSES",
    "ARCH_G2_CANONICAL_BUNDLE_FIELDS",
    "ARCH_G2_CONTRACT_VERSION",
    "ARCH_G2_DEFAULT_INSTANCES_PER_LENGTH",
    "ARCH_G2_DEFAULT_THRESHOLD",
    "ARCH_G2_DEPRECATED_LEGACY_BUNDLE_FIELDS",
    "ARCH_G2_GROUP_NAME",
    "ARCH_G2_MIN_THRESHOLD",
    "ARCH_G2_REQUIRED_LENGTHS",
    "EXPRESSIVITY_CLASS_HYBRID_EXPLICIT_STATE",
    "EXPRESSIVITY_CLASS_NC1",
    "EXPRESSIVITY_CLASS_TC0",
    "EXPRESSIVITY_CLASS_TC0_SSM_LINEAR",
    "NEGATIVE_BOUNDARY_REPORT_DOMAIN",
    "PERMUTATION_COMPOSITION_REPORT_DOMAIN",
    "PERMUTATION_STATUS_IN_CLASS",
    "PERMUTATION_STATUS_OUT_OF_CLASS",
    "REASON_ARCH_G2_DIGEST_MISMATCH",
    "REASON_ARCH_G2_DUPLICATE_CONTRACT",
    "REASON_ARCH_G2_EMPTY_NEGATIVE_BOUNDARY",
    "REASON_ARCH_G2_INVALID_REPORT",
    "REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE",
    "REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS",
    "S5_DEGREE",
    "S5_IDENTITY",
    "SUB_NC1_TC0_CLASSES",
    "TC0_EXPRESSIVITY_CLASSES",
    "ArchExpressivityBenchError",
    "ArchG2CanonicalEvidence",
    "NegativeBoundaryBenchmarkReport",
    "NegativeBoundaryCase",
    "PermutationCompositionReport",
    "PermutationCompositionSuite",
    "PermutationPredictor",
    "adapt_f2_battery_verdict_to_arch_g2",
    "adapt_legacy_negative_boundary_cases_to_report",
    "adapt_legacy_s5_verdict_to_report",
    "build_negative_boundary_report",
    "compose_s5",
    "compose_s5_sequence",
    "is_valid_s5_permutation",
    "verify_negative_boundary_report",
    "verify_permutation_composition_report",
    "verify_single_arch_g2_bundle_contract",
]
