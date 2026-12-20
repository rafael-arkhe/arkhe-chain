"""Contrato de interface pura e fail-closed `AblationVerdict` para ablação ACAL multi-seed e OOD.

Define os tipos imutáveis, enumerações e protocolos do contrato de ablação ACAL
(`n >= 5` seeds, separação estatística verificável, exigência de degradação real sob ablação,
rejeição de ablação no-op e de auto-relato não fundamentado, e piso OOD `>= 0.50`) sob
disciplina epistêmica estrita (`τ`).

Regras epistêmicas inegociáveis:
- É proibido afirmar consciência fenomenal, qualia ou usar IIT `Φ` como métrica.
- Em simulação em memória ou sem replicação externa cega independente, o rótulo `τ` nunca
  pode ser promovido para `CONFIRMADO` e o veredito permanece `NOT_DEMONSTRATED` ou rejeitado.
- Quando o escore OOD está abaixo do piso pré-registrado (`< 0.50`), o contrato exige
  obrigatoriamente `status = NOT_DEMONSTRATED`, `tau_label = HIPÓTESE` e `passed = False`.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

ACAL_ABLATION_SCHEMA_VERSION: str = "arkhe.acal-ablation-verdict.v1"
ACAL_ABLATION_DOMAIN: bytes = b"ARKHE:ACAL:ABLATION-VERDICT:v1\x00"

DEFAULT_MIN_ACAL_SEEDS: int = 5
DEFAULT_ACAL_ALPHA: float = 0.05
DEFAULT_MIN_DEGRADATION: float = 0.05
DEFAULT_MIN_OOD_FLOOR: float = 0.50
DEFAULT_MAX_BUDGET_RATIO: float = 1.25

# Marcadores proibidos em auto-relatos cognitivos (alegações fenomenais ou IIT Phi).
FORBIDDEN_PHENOMENAL_MARKERS: tuple[str, ...] = (
    "iit",
    "phi=",
    "φ",
    "qualia",
    "phenomenal consciousness",
    "consciência fenomenal",
    "consciencia fenomenal",
    "senciência",
    "senciencia",
    "sentience",
    "subjective experience",
    "experiência subjetiva",
    "experiencia subjetiva",
)


class AblationOutcomeStatus(str, Enum):
    """Estados discretos e fail-closed possíveis para um `AblationVerdict`."""

    VERIFIED_IN_SCOPE = "VERIFIED_IN_SCOPE"
    NOT_DEMONSTRATED = "NOT_DEMONSTRATED"
    REJECTED_NOOP_ABLATION = "REJECTED_NOOP_ABLATION"
    REJECTED_UNGROUNDED_SELF_REPORT = "REJECTED_UNGROUNDED_SELF_REPORT"
    REJECTED_INSUFFICIENT_SEEDS = "REJECTED_INSUFFICIENT_SEEDS"


class AcalTauLabel(str, Enum):
    """Rótulos epistêmicos `τ` canônicos permitidos para vereditos ACAL."""

    HIPOTESE = "HIPÓTESE"
    DERIVADO = "DERIVADO"
    REPORTADO = "REPORTADO"
    CONFIRMADO = "CONFIRMADO"
    NAO_ENCONTRADO = "NÃO ENCONTRADO"


class AblationFailureCode(str, Enum):
    """Códigos discretos de falha/rejeição fail-closed no contrato `AblationVerdict`."""

    INSUFFICIENT_SEEDS = "insufficient_seeds"
    NOOP_ABLATION_FLAG = "noop_ablation_flag"
    NOOP_IDENTICAL_SCORES = "noop_identical_scores"
    NOOP_IDENTICAL_STATE_DIGEST = "noop_identical_state_digest"
    NO_REAL_DEGRADATION = "no_real_degradation"
    NOT_STATISTICALLY_SIGNIFICANT = "not_statistically_significant"
    UNGROUNDED_SELF_REPORT = "ungrounded_self_report"
    FORBIDDEN_PHENOMENAL_CLAIM = "forbidden_phenomenal_claim"
    OOD_BELOW_FLOOR = "ood_below_floor"
    COMPUTE_BUDGET_EXCEEDED = "compute_budget_exceeded"
    MISSING_EXTERNAL_BLIND_REPLICATION = "missing_external_blind_replication"


class AblationVerdictContractError(ValueError):
    """Exceção fail-closed disparada em violações estruturais ou epistêmicas de `AblationVerdict`."""

    def __init__(
        self, message: str, *, reason: str = "ablation_verdict_contract_violation"
    ) -> None:
        super().__init__(message)
        self.reason = reason


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AblationVerdictContractError(
            f"Campo textual '{field_name}' deve ser string não vazia.",
            reason=f"invalid_{field_name}",
        )
    return value.strip()


def _require_finite_float(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AblationVerdictContractError(
            f"Campo numérico '{field_name}' inválido: {value!r}",
            reason=f"invalid_{field_name}",
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise AblationVerdictContractError(
            f"Campo numérico '{field_name}' deve ser finito: {value!r}",
            reason=f"non_finite_{field_name}",
        )
    if min_value is not None and fval < min_value:
        raise AblationVerdictContractError(
            f"Campo numérico '{field_name}' abaixo do mínimo ({min_value}): {value!r}",
            reason=f"below_min_{field_name}",
        )
    if max_value is not None and fval > max_value:
        raise AblationVerdictContractError(
            f"Campo numérico '{field_name}' acima do máximo ({max_value}): {value!r}",
            reason=f"above_max_{field_name}",
        )
    return fval


def _canonical_digest(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    return hashlib.sha256(ACAL_ABLATION_DOMAIN + encoded).hexdigest()


@dataclass(frozen=True)
class AblationSeedPair:
    """Par determinístico de execução (`coupled` vs. `ablated`) para uma única semente."""

    seed: int
    coupled_score: float
    ablated_score: float
    lesion_applied: bool
    coupled_state_digest: str
    ablated_state_digest: str
    coupled_self_report_active: bool = True
    ablated_self_report_active: bool = False
    self_report_claims: tuple[str, ...] = ()

    def validate(self) -> AblationSeedPair:
        """Valida invariantes estruturais do par de ablação em modo fail-closed."""
        if isinstance(self.seed, bool) or not isinstance(self.seed, int) or self.seed < 0:
            raise AblationVerdictContractError(
                f"Seed inválida em AblationSeedPair: {self.seed!r}",
                reason="invalid_seed",
            )
        _require_finite_float(self.coupled_score, "coupled_score")
        _require_finite_float(self.ablated_score, "ablated_score")
        if not isinstance(self.lesion_applied, bool):
            raise AblationVerdictContractError(
                "lesion_applied deve ser booleano explícito.",
                reason="invalid_lesion_applied",
            )
        _require_non_empty_str(self.coupled_state_digest, "coupled_state_digest")
        _require_non_empty_str(self.ablated_state_digest, "ablated_state_digest")
        if not isinstance(self.coupled_self_report_active, bool) or not isinstance(
            self.ablated_self_report_active, bool
        ):
            raise AblationVerdictContractError(
                "Flags de auto-relato devem ser booleanas.",
                reason="invalid_self_report_flags",
            )
        return self

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o par de semente em dicionário canônico determinístico."""
        self.validate()
        return {
            "ablated_score": round(float(self.ablated_score), 6),
            "ablated_self_report_active": bool(self.ablated_self_report_active),
            "ablated_state_digest": self.ablated_state_digest.strip(),
            "coupled_score": round(float(self.coupled_score), 6),
            "coupled_self_report_active": bool(self.coupled_self_report_active),
            "coupled_state_digest": self.coupled_state_digest.strip(),
            "lesion_applied": bool(self.lesion_applied),
            "seed": int(self.seed),
            "self_report_claims": [str(claim) for claim in self.self_report_claims],
        }


@dataclass(frozen=True)
class AblationEvaluationConfig:
    """Parâmetros pré-registrados e imutáveis para avaliação de ablação ACAL."""

    protocol_id: str
    lesion_target: str
    min_seeds: int = DEFAULT_MIN_ACAL_SEEDS
    alpha: float = DEFAULT_ACAL_ALPHA
    min_degradation: float = DEFAULT_MIN_DEGRADATION
    min_ood_score: float | None = DEFAULT_MIN_OOD_FLOOR
    max_budget_ratio: float = DEFAULT_MAX_BUDGET_RATIO
    require_external_replication: bool = True

    def validate(self) -> AblationEvaluationConfig:
        """Valida em modo fail-closed que pisos pré-registrados não foram afrouxados."""
        _require_non_empty_str(self.protocol_id, "protocol_id")
        _require_non_empty_str(self.lesion_target, "lesion_target")
        if (
            isinstance(self.min_seeds, bool)
            or not isinstance(self.min_seeds, int)
            or self.min_seeds < DEFAULT_MIN_ACAL_SEEDS
        ):
            raise AblationVerdictContractError(
                f"min_seeds deve ser inteiro >= {DEFAULT_MIN_ACAL_SEEDS}, recebido: {self.min_seeds!r}",
                reason="min_seeds_below_protocol_floor",
            )
        _require_finite_float(self.alpha, "alpha", min_value=1e-6, max_value=0.05)
        _require_finite_float(self.min_degradation, "min_degradation", min_value=1e-6)
        if self.min_ood_score is not None:
            _require_finite_float(
                self.min_ood_score,
                "min_ood_score",
                min_value=DEFAULT_MIN_OOD_FLOOR,
                max_value=1.0,
            )
        _require_finite_float(self.max_budget_ratio, "max_budget_ratio", min_value=1.0)
        if not isinstance(self.require_external_replication, bool):
            raise AblationVerdictContractError(
                "require_external_replication deve ser booleano.",
                reason="invalid_require_external_replication",
            )
        return self

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a configuração pré-registrada em dicionário canônico."""
        self.validate()
        return {
            "alpha": round(float(self.alpha), 6),
            "lesion_target": self.lesion_target.strip(),
            "max_budget_ratio": round(float(self.max_budget_ratio), 6),
            "min_degradation": round(float(self.min_degradation), 6),
            "min_ood_score": (
                None if self.min_ood_score is None else round(float(self.min_ood_score), 6)
            ),
            "min_seeds": int(self.min_seeds),
            "protocol_id": self.protocol_id.strip(),
            "require_external_replication": bool(self.require_external_replication),
        }


@dataclass(frozen=True)
class AblationVerdict:
    """Veredito discreto, determinístico e fail-closed de ablação ACAL multi-seed + OOD."""

    schema_version: str
    protocol_id: str
    lesion_target: str
    seed_count: int
    seeds: tuple[int, ...]
    coupled_mean: float
    ablated_mean: float
    degradation: float
    welch_t_statistic: float
    welch_df: float
    welch_p_value: float
    sign_test_p_value: float
    wins: int
    losses: int
    ties: int
    ood_score: float | None
    ood_floor: float | None
    ood_passed: bool
    budget_ratio: float | None
    within_budget: bool
    noop_detected: bool
    ungrounded_self_report_detected: bool
    external_replication_verified: bool
    status: AblationOutcomeStatus
    tau_label: AcalTauLabel
    passed: bool
    failure_codes: tuple[AblationFailureCode, ...]
    diagnostics_ptbr: tuple[str, ...]
    verdict_digest: str

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa os campos canônicos (sem `verdict_digest`) para cálculo de digest."""
        return {
            "ablated_mean": round(float(self.ablated_mean), 6),
            "budget_ratio": (
                None if self.budget_ratio is None else round(float(self.budget_ratio), 6)
            ),
            "coupled_mean": round(float(self.coupled_mean), 6),
            "degradation": round(float(self.degradation), 6),
            "diagnostics_ptbr": list(self.diagnostics_ptbr),
            "external_replication_verified": bool(self.external_replication_verified),
            "failure_codes": [code.value for code in self.failure_codes],
            "lesion_target": self.lesion_target,
            "losses": int(self.losses),
            "noop_detected": bool(self.noop_detected),
            "ood_floor": None if self.ood_floor is None else round(float(self.ood_floor), 6),
            "ood_passed": bool(self.ood_passed),
            "ood_score": None if self.ood_score is None else round(float(self.ood_score), 6),
            "passed": bool(self.passed),
            "protocol_id": self.protocol_id,
            "schema_version": self.schema_version,
            "seed_count": int(self.seed_count),
            "seeds": [int(s) for s in self.seeds],
            "sign_test_p_value": round(float(self.sign_test_p_value), 6),
            "status": self.status.value,
            "tau_label": self.tau_label.value,
            "ties": int(self.ties),
            "ungrounded_self_report_detected": bool(self.ungrounded_self_report_detected),
            "welch_df": round(float(self.welch_df), 6),
            "welch_p_value": round(float(self.welch_p_value), 6),
            "welch_t_statistic": round(float(self.welch_t_statistic), 6),
            "wins": int(self.wins),
            "within_budget": bool(self.within_budget),
        }

    def compute_digest(self) -> str:
        """Recalcula o digest SHA-256 canônico do veredito."""
        return _canonical_digest(self.to_canonical_dict())

    def verify_fail_closed(self) -> AblationVerdict:
        """Verifica invariantes fail-closed e disciplina epistêmica `τ` do veredito."""
        if self.schema_version != ACAL_ABLATION_SCHEMA_VERSION:
            raise AblationVerdictContractError(
                f"schema_version incompatível em AblationVerdict: {self.schema_version!r}",
                reason="unsupported_schema_version",
            )
        if self.verdict_digest != self.compute_digest():
            raise AblationVerdictContractError(
                "verdict_digest divergente do conteúdo canônico de AblationVerdict.",
                reason="verdict_digest_mismatch",
            )
        if self.tau_label is AcalTauLabel.CONFIRMADO and not self.external_replication_verified:
            raise AblationVerdictContractError(
                "tau_label='CONFIRMADO' proibido sem replicação externa cega verificada.",
                reason="forged_confirmado_without_external_replication",
            )
        if self.noop_detected and (
            self.passed or self.status is not AblationOutcomeStatus.REJECTED_NOOP_ABLATION
        ):
            raise AblationVerdictContractError(
                "Ablação no-op detectada deve falhar fechada com REJECTED_NOOP_ABLATION.",
                reason="noop_ablation_not_rejected",
            )
        if self.ungrounded_self_report_detected and (
            self.passed or self.status is not AblationOutcomeStatus.REJECTED_UNGROUNDED_SELF_REPORT
        ):
            raise AblationVerdictContractError(
                "Auto-relato não fundamentado deve falhar fechado com REJECTED_UNGROUNDED_SELF_REPORT.",
                reason="ungrounded_self_report_not_rejected",
            )
        if self.seed_count < DEFAULT_MIN_ACAL_SEEDS and self.passed:
            raise AblationVerdictContractError(
                f"Veredito aprovado com seed_count={self.seed_count} < {DEFAULT_MIN_ACAL_SEEDS}.",
                reason="forged_pass_with_insufficient_seeds",
            )
        if self.ood_floor is not None:
            if self.ood_score is None or self.ood_score < self.ood_floor:
                if (
                    self.passed
                    or self.ood_passed
                    or self.status is AblationOutcomeStatus.VERIFIED_IN_SCOPE
                    or self.tau_label is not AcalTauLabel.HIPOTESE
                ):
                    raise AblationVerdictContractError(
                        "OOD abaixo do piso exige NOT_DEMONSTRATED/rejeição com tau_label=HIPÓTESE.",
                        reason="forged_ood_pass_below_floor",
                    )
        if self.status is AblationOutcomeStatus.VERIFIED_IN_SCOPE:
            if not self.passed or not self.within_budget or not self.ood_passed:
                raise AblationVerdictContractError(
                    "VERIFIED_IN_SCOPE exige passed=True, within_budget=True e ood_passed=True.",
                    reason="inconsistent_verified_status",
                )
            if self.failure_codes:
                raise AblationVerdictContractError(
                    "VERIFIED_IN_SCOPE não pode conter failure_codes ativos.",
                    reason="verified_status_with_failure_codes",
                )
        return self


@runtime_checkable
class AblatableCognitiveCandidate(Protocol):
    """Protocolo de candidato cognitivo ablatável para avaliação ACAL multi-seed."""

    def run_coupled(self, seed: int) -> tuple[float, str, bool, tuple[str, ...]]:
        """Executa a condição íntegra e retorna `(score, state_digest, self_report_active, claims)`."""
        ...

    def run_ablated(self, seed: int) -> tuple[float, str, bool, bool, tuple[str, ...]]:
        """Executa a condição ablada e retorna `(score, state_digest, lesion_applied, self_report_active, claims)`."""
        ...


@runtime_checkable
class AblationVerdictEvaluatorProtocol(Protocol):
    """Protocolo canônico do avaliador fail-closed de `AblationVerdict`."""

    def evaluate(
        self,
        pairs: Sequence[AblationSeedPair],
        *,
        config: AblationEvaluationConfig,
        ood_score: float | None = None,
        budget_ratio: float | None = None,
        external_replication_verified: bool = False,
    ) -> AblationVerdict:
        """Avalia pares multi-seed (`n >= 5`) e emite `AblationVerdict` verificável."""
        ...
