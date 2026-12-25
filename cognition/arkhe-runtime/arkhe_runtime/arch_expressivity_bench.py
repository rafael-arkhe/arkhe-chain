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
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from arkhe_runtime.eval_receipt import canonical_json_bytes, normalize_canonical_float

ARCH_G2_CONTRACT_VERSION = "arkhe.arch-g2.s5-negative-boundary.v1"
ARCH_G2_GROUP_NAME = "S5"
ARCH_G2_REQUIRED_LENGTHS: tuple[int, ...] = (4, 8, 16, 32)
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
        if norm_threshold <= 0.0:
            raise ArchExpressivityBenchError(
                "ARCH-G2: threshold deve ser estritamente positivo (> 0.0).",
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
    for raw_len in report.lengths:
        if isinstance(raw_len, bool) or not isinstance(raw_len, int) or raw_len < 1:
            raise ArchExpressivityBenchError(
                f"ARCH-G2: comprimento inválido em report.lengths: {raw_len!r}.",
                reason=REASON_ARCH_G2_INVALID_REPORT,
            )
        norm_lengths.append(raw_len)
    if not set(ARCH_G2_REQUIRED_LENGTHS).issubset(norm_lengths):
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
    if threshold <= 0.0:
        raise ArchExpressivityBenchError(
            "ARCH-G2: threshold deve ser > 0.0.",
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
    for req_len in norm_lengths:
        if req_len not in parsed_acc:
            raise ArchExpressivityBenchError(
                f"ARCH-G2: accuracy_by_length omite comprimento obrigatório L={req_len}.",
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
    "EXPRESSIVITY_CLASS_TC0_SSM_LINEAR",
    "NEGATIVE_BOUNDARY_REPORT_DOMAIN",
    "PERMUTATION_COMPOSITION_REPORT_DOMAIN",
    "PERMUTATION_STATUS_IN_CLASS",
    "PERMUTATION_STATUS_OUT_OF_CLASS",
    "REASON_ARCH_G2_DIGEST_MISMATCH",
    "REASON_ARCH_G2_EMPTY_NEGATIVE_BOUNDARY",
    "REASON_ARCH_G2_INVALID_REPORT",
    "REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE",
    "REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS",
    "S5_DEGREE",
    "S5_IDENTITY",
    "SUB_NC1_TC0_CLASSES",
    "TC0_EXPRESSIVITY_CLASSES",
    "ArchExpressivityBenchError",
    "NegativeBoundaryBenchmarkReport",
    "NegativeBoundaryCase",
    "PermutationCompositionReport",
    "PermutationCompositionSuite",
    "PermutationPredictor",
    "build_negative_boundary_report",
    "compose_s5",
    "compose_s5_sequence",
    "is_valid_s5_permutation",
    "verify_negative_boundary_report",
    "verify_permutation_composition_report",
]
