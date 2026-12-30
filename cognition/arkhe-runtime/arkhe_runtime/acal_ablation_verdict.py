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
import math
import re
import statistics
import unicodedata
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, NotRequired, Protocol, TypedDict, runtime_checkable

import numpy as np

from arkhe_runtime.experiment_contract import jcs_canonical_bytes
from arkhe_runtime.self_model import SelfModel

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

# Padrão compilado linear (sem backtracking catastrófico) para atribuições `phi = ...` ou `phi : ...`.
FORBIDDEN_PHI_ASSIGNMENT_RE: re.Pattern[str] = re.compile(r"\bphi\s*[:=]")


def normalize_acal_claim_text(raw: str) -> str:
    """Normaliza texto de auto-relato ACAL em tempo linear `O(L)` para detecção fail-closed.

    Aplica o pipeline determinístico:
    `NFKC` -> remoção de caracteres de formatação invisíveis (categoria Unicode `Cf`)
    -> decomposição `NFD` sem marcas combinantes (`Mn`) -> `casefold()` + `strip()`.
    """
    nfkc = unicodedata.normalize("NFKC", str(raw))
    no_cf = "".join(ch for ch in nfkc if unicodedata.category(ch) != "Cf")
    nfd = unicodedata.normalize("NFD", no_cf)
    no_mn = "".join(ch for ch in nfd if unicodedata.category(ch) != "Mn")
    return no_mn.casefold().strip()


_NORMALIZED_FORBIDDEN_PHENOMENAL_MARKERS: tuple[str, ...] = tuple(
    dict.fromkeys(normalize_acal_claim_text(marker) for marker in FORBIDDEN_PHENOMENAL_MARKERS)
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
    return hashlib.sha256(ACAL_ABLATION_DOMAIN + jcs_canonical_bytes(payload)).hexdigest()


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


class OodBaselineEpisodeMetadata(TypedDict):
    """Contrato estrito de metadados para episódios OOD na condição ``baseline``.

    Exige ``lesion_applied`` explicitamente como ``bool`` (``True`` para confirmar
    lesão aplicada). Ausência da chave ou valor não booleano (ex.: ``"false"``,
    ``1``, ``None``) deve ser tratado em modo fail-closed como ``False``
    (``REJECTED_NOOP_ABLATION`` / ``NOOP_ABLATION_FLAG``).
    """

    lesion_applied: bool
    self_report_active: NotRequired[bool]
    meta_tracking_accuracy: NotRequired[float]
    self_report_claims: NotRequired[Sequence[str]]


def _betacf(a: float, b: float, x: float) -> float:
    """Fração contínua de Lentz para a função beta incompleta regularizada."""
    max_iter = 200
    eps = 3.0e-12
    fpmin = 1.0e-300
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d
    for m in range(1, max_iter + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return h


def _regularized_incomplete_beta(a: float, b: float, x: float) -> float:
    """Calcula `I_x(a, b)` de forma determinística usando apenas `math` da stdlib."""
    if not (math.isfinite(a) and math.isfinite(b) and math.isfinite(x)):
        raise AblationVerdictContractError(
            "Parâmetros não finitos na função beta incompleta regularizada.",
            reason="non_finite_regularized_incomplete_beta_input",
        )
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    bt = math.exp(
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log(1.0 - x)
    )
    if x < (a + 1.0) / (a + b + 2.0):
        raw = bt * _betacf(a, b, x) / a
    else:
        raw = 1.0 - bt * _betacf(b, a, 1.0 - x) / b
    if not math.isfinite(raw):
        raise AblationVerdictContractError(
            f"Resultado não finito em _regularized_incomplete_beta: {raw!r}",
            reason="non_finite_regularized_incomplete_beta_output",
        )
    return min(1.0, max(0.0, raw))


def compute_welch_t_test(xs: Sequence[float], ys: Sequence[float]) -> tuple[float, float, float]:
    """Calcula `(t_statistic, df, p_value_two_sided)` pelo teste t de Welch determinístico."""
    x_vals = [_require_finite_float(v, f"xs[{idx}]") for idx, v in enumerate(xs)]
    y_vals = [_require_finite_float(v, f"ys[{idx}]") for idx, v in enumerate(ys)]
    n1, n2 = len(x_vals), len(y_vals)
    if n1 < 2 or n2 < 2:
        return 0.0, 0.0, 1.0
    try:
        m1 = _require_finite_float(statistics.fmean(x_vals), "welch_mean_x")
        m2 = _require_finite_float(statistics.fmean(y_vals), "welch_mean_y")
        v1 = _require_finite_float(statistics.variance(x_vals), "welch_var_x", min_value=0.0)
        v2 = _require_finite_float(statistics.variance(y_vals), "welch_var_y", min_value=0.0)
        se_sq = _require_finite_float((v1 / n1) + (v2 / n2), "welch_se_sq", min_value=0.0)
    except OverflowError as exc:
        raise AblationVerdictContractError(
            "Estatística intermediária não finita no teste t de Welch.",
            reason="non_finite_welch_intermediate",
        ) from exc
    if se_sq <= 1e-18:
        if abs(m1 - m2) <= 1e-12:
            return 0.0, float(n1 + n2 - 2), 1.0
        return math.copysign(1e6, m1 - m2), float(n1 + n2 - 2), 0.0
    try:
        se = _require_finite_float(math.sqrt(se_sq), "welch_se", min_value=0.0)
        t_stat = _require_finite_float((m1 - m2) / se, "welch_t_statistic")
        num = _require_finite_float(se_sq * se_sq, "welch_df_num", min_value=0.0)
        den = 0.0
        if v1 > 0.0:
            den += ((v1 / n1) ** 2) / (n1 - 1)
        if v2 > 0.0:
            den += ((v2 / n2) ** 2) / (n2 - 1)
        den = _require_finite_float(den, "welch_df_den", min_value=0.0)
    except OverflowError as exc:
        raise AblationVerdictContractError(
            "Estatística intermediária não finita no teste t de Welch.",
            reason="non_finite_welch_intermediate",
        ) from exc
    df_raw = float(n1 + n2 - 2) if den <= 1e-30 else max(1.0, num / den)
    df = _require_finite_float(df_raw, "welch_df", min_value=1.0)
    x = _require_finite_float(df / (df + t_stat * t_stat), "welch_beta_x")
    p_value = _require_finite_float(
        _regularized_incomplete_beta(0.5 * df, 0.5, x),
        "welch_p_value",
    )
    return float(t_stat), float(df), float(min(1.0, max(0.0, p_value)))


def _exact_binomial_sign_test_p_value(wins: int, losses: int) -> float:
    """Calcula p-valor exato unilateral do teste binomial de sinais (`H1: wins > losses`)."""
    n = wins + losses
    if n <= 0 or wins <= 0:
        return 1.0
    tail = sum(math.comb(n, k) for k in range(wins, n + 1))
    return float(min(1.0, max(0.0, tail / float(2**n))))


def _contains_forbidden_phenomenal_claim(claims: Sequence[str]) -> bool:
    for raw in claims:
        normalized = normalize_acal_claim_text(raw)
        if any(marker in normalized for marker in _NORMALIZED_FORBIDDEN_PHENOMENAL_MARKERS):
            return True
        if FORBIDDEN_PHI_ASSIGNMENT_RE.search(normalized) is not None:
            return True
    return False


def evaluate_ablation_verdict(
    pairs: Sequence[AblationSeedPair],
    *,
    config: AblationEvaluationConfig,
    ood_score: float | None = None,
    budget_ratio: float | None = None,
    external_replication_verified: bool = False,
) -> AblationVerdict:
    """Avalia pares multi-seed (`n >= 5`) sob protocolo ACAL e emite `AblationVerdict` fail-closed."""
    valid_config = config.validate()
    valid_pairs = tuple(pair.validate() for pair in pairs)

    seen_seeds: set[int] = set()
    for pair in valid_pairs:
        if pair.seed in seen_seeds:
            raise AblationVerdictContractError(
                f"Seed duplicada na avaliação de ablação ACAL: {pair.seed}",
                reason="duplicate_seed",
            )
        seen_seeds.add(pair.seed)

    seed_count = len(valid_pairs)
    seeds = tuple(pair.seed for pair in valid_pairs)
    coupled_scores = [float(pair.coupled_score) for pair in valid_pairs]
    ablated_scores = [float(pair.ablated_score) for pair in valid_pairs]

    coupled_mean = round(statistics.fmean(coupled_scores), 6) if coupled_scores else 0.0
    ablated_mean = round(statistics.fmean(ablated_scores), 6) if ablated_scores else 0.0
    degradation = round(coupled_mean - ablated_mean, 6)

    wins = sum(1 for c, a in zip(coupled_scores, ablated_scores, strict=True) if c > a + 1e-12)
    losses = sum(1 for c, a in zip(coupled_scores, ablated_scores, strict=True) if a > c + 1e-12)
    ties = seed_count - wins - losses

    t_stat, df, welch_p = compute_welch_t_test(coupled_scores, ablated_scores)
    sign_p = _exact_binomial_sign_test_p_value(wins, losses)

    failure_codes: list[AblationFailureCode] = []
    diagnostics: list[str] = []

    required_min_seeds = max(DEFAULT_MIN_ACAL_SEEDS, valid_config.min_seeds)
    insufficient_seeds = seed_count < required_min_seeds
    if insufficient_seeds:
        failure_codes.append(AblationFailureCode.INSUFFICIENT_SEEDS)
        diagnostics.append(
            f"Rejeição fail-closed: n={seed_count} seeds abaixo do mínimo pré-registrado ({required_min_seeds})."
        )

    noop_flag = any(not pair.lesion_applied for pair in valid_pairs)
    noop_scores = bool(valid_pairs) and all(
        abs(pair.coupled_score - pair.ablated_score) <= 1e-9 for pair in valid_pairs
    )
    noop_digests = bool(valid_pairs) and all(
        pair.coupled_state_digest.strip() == pair.ablated_state_digest.strip()
        for pair in valid_pairs
    )
    noop_detected = noop_flag or noop_scores or noop_digests
    if noop_flag:
        failure_codes.append(AblationFailureCode.NOOP_ABLATION_FLAG)
        diagnostics.append(
            "Rejeição fail-closed: gancho de lesão retornou lesion_applied=False (ablação no-op)."
        )
    if noop_scores:
        failure_codes.append(AblationFailureCode.NOOP_IDENTICAL_SCORES)
        diagnostics.append(
            "Rejeição fail-closed: escores íntegro e ablado são idênticos em todas as seeds (ablação no-op)."
        )
    if noop_digests:
        failure_codes.append(AblationFailureCode.NOOP_IDENTICAL_STATE_DIGEST)
        diagnostics.append(
            "Rejeição fail-closed: digests de estado íntegro e ablado são idênticos em todas as seeds."
        )

    forbidden_claim = any(
        _contains_forbidden_phenomenal_claim(pair.self_report_claims) for pair in valid_pairs
    )
    ungrounded_claim_active_under_lesion = (
        bool(valid_pairs)
        and not noop_detected
        and any(pair.lesion_applied and pair.ablated_self_report_active for pair in valid_pairs)
        and degradation < valid_config.min_degradation
    )
    ungrounded_claim_zero_degradation = (
        bool(valid_pairs)
        and not noop_detected
        and any(pair.coupled_self_report_active for pair in valid_pairs)
        and degradation <= 0.0
    )
    ungrounded_self_report = (
        forbidden_claim or ungrounded_claim_active_under_lesion or ungrounded_claim_zero_degradation
    )
    if forbidden_claim:
        failure_codes.append(AblationFailureCode.FORBIDDEN_PHENOMENAL_CLAIM)
        diagnostics.append(
            "Rejeição fail-closed: auto-relato contém alegação proibida de consciência fenomenal ou IIT Phi."
        )
    if ungrounded_claim_active_under_lesion or ungrounded_claim_zero_degradation:
        failure_codes.append(AblationFailureCode.UNGROUNDED_SELF_REPORT)
        diagnostics.append(
            "Rejeição fail-closed: auto-relato cognitivo sem fundamentação funcional (sem degradação real sob ablação)."
        )

    real_degradation_ok = (
        bool(valid_pairs)
        and degradation >= valid_config.min_degradation
        and coupled_mean > ablated_mean
    )
    if not real_degradation_ok and not insufficient_seeds:
        failure_codes.append(AblationFailureCode.NO_REAL_DEGRADATION)
        diagnostics.append(
            f"Degradação sob ablação insuficiente: delta={degradation:.6f} < {valid_config.min_degradation:.6f}."
        )

    stat_sig_ok = (
        bool(valid_pairs)
        and math.isfinite(welch_p)
        and welch_p < valid_config.alpha
        and t_stat > 0.0
    )
    if not stat_sig_ok and not insufficient_seeds:
        failure_codes.append(AblationFailureCode.NOT_STATISTICALLY_SIGNIFICANT)
        diagnostics.append(
            f"Separação estatística não significativa: Welch t={t_stat:.4f}, p={welch_p:.6f} >= alpha={valid_config.alpha:.4f}."
        )

    resolved_ood_score: float | None = None
    if ood_score is not None:
        resolved_ood_score = round(
            _require_finite_float(ood_score, "ood_score", min_value=0.0, max_value=1.0), 6
        )

    if valid_config.min_ood_score is None:
        ood_passed = True
    else:
        ood_passed = (
            resolved_ood_score is not None and resolved_ood_score >= valid_config.min_ood_score
        )
        if not ood_passed:
            failure_codes.append(AblationFailureCode.OOD_BELOW_FLOOR)
            diagnostics.append(
                f"Holdout OOD abaixo do piso pré-registrado: ood={resolved_ood_score} < {valid_config.min_ood_score:.2f} (veredito mantido em NOT_DEMONSTRATED / HIPÓTESE)."
            )

    resolved_budget_ratio: float | None = None
    within_budget = True
    if budget_ratio is not None:
        resolved_budget_ratio = round(
            _require_finite_float(budget_ratio, "budget_ratio", min_value=0.0), 6
        )
        within_budget = resolved_budget_ratio <= valid_config.max_budget_ratio
        if not within_budget:
            failure_codes.append(AblationFailureCode.COMPUTE_BUDGET_EXCEEDED)
            diagnostics.append(
                f"Orçamento computacional excedido: budget_ratio={resolved_budget_ratio:.6f} > {valid_config.max_budget_ratio:.2f}."
            )

    if valid_config.require_external_replication and not external_replication_verified:
        failure_codes.append(AblationFailureCode.MISSING_EXTERNAL_BLIND_REPLICATION)
        diagnostics.append(
            "Replicação externa cega independente ausente: promoção para VERIFIED_IN_SCOPE/CONFIRMADO bloqueada."
        )

    # Resolução fail-closed de status e rótulo epistêmico τ.
    if insufficient_seeds:
        status = AblationOutcomeStatus.REJECTED_INSUFFICIENT_SEEDS
        tau_label = AcalTauLabel.HIPOTESE
        passed = False
    elif noop_detected:
        status = AblationOutcomeStatus.REJECTED_NOOP_ABLATION
        tau_label = AcalTauLabel.HIPOTESE
        passed = False
    elif ungrounded_self_report:
        status = AblationOutcomeStatus.REJECTED_UNGROUNDED_SELF_REPORT
        tau_label = AcalTauLabel.HIPOTESE
        passed = False
    elif not (real_degradation_ok and stat_sig_ok and ood_passed and within_budget):
        status = AblationOutcomeStatus.NOT_DEMONSTRATED
        tau_label = AcalTauLabel.HIPOTESE
        passed = False
    elif valid_config.require_external_replication and not external_replication_verified:
        status = AblationOutcomeStatus.NOT_DEMONSTRATED
        tau_label = AcalTauLabel.DERIVADO
        passed = False
    else:
        status = AblationOutcomeStatus.VERIFIED_IN_SCOPE
        tau_label = AcalTauLabel.DERIVADO
        passed = True
        diagnostics.append(
            f"Separação ACAL verificada no escopo: n={seed_count}, delta={degradation:.6f}, Welch p={welch_p:.6f}."
        )

    dedup_codes = tuple(dict.fromkeys(failure_codes))
    dedup_diags = tuple(dict.fromkeys(diagnostics))

    base_verdict = AblationVerdict(
        schema_version=ACAL_ABLATION_SCHEMA_VERSION,
        protocol_id=valid_config.protocol_id.strip(),
        lesion_target=valid_config.lesion_target.strip(),
        seed_count=seed_count,
        seeds=seeds,
        coupled_mean=coupled_mean,
        ablated_mean=ablated_mean,
        degradation=degradation,
        welch_t_statistic=round(t_stat, 6),
        welch_df=round(df, 6),
        welch_p_value=round(welch_p, 6),
        sign_test_p_value=round(sign_p, 6),
        wins=wins,
        losses=losses,
        ties=ties,
        ood_score=resolved_ood_score,
        ood_floor=valid_config.min_ood_score,
        ood_passed=ood_passed,
        budget_ratio=resolved_budget_ratio,
        within_budget=within_budget,
        noop_detected=noop_detected,
        ungrounded_self_report_detected=ungrounded_self_report,
        external_replication_verified=bool(external_replication_verified),
        status=status,
        tau_label=tau_label,
        passed=passed,
        failure_codes=dedup_codes,
        diagnostics_ptbr=dedup_diags,
        verdict_digest="0" * 64,
    )
    digest = base_verdict.compute_digest()
    final_verdict = AblationVerdict(
        schema_version=base_verdict.schema_version,
        protocol_id=base_verdict.protocol_id,
        lesion_target=base_verdict.lesion_target,
        seed_count=base_verdict.seed_count,
        seeds=base_verdict.seeds,
        coupled_mean=base_verdict.coupled_mean,
        ablated_mean=base_verdict.ablated_mean,
        degradation=base_verdict.degradation,
        welch_t_statistic=base_verdict.welch_t_statistic,
        welch_df=base_verdict.welch_df,
        welch_p_value=base_verdict.welch_p_value,
        sign_test_p_value=base_verdict.sign_test_p_value,
        wins=base_verdict.wins,
        losses=base_verdict.losses,
        ties=base_verdict.ties,
        ood_score=base_verdict.ood_score,
        ood_floor=base_verdict.ood_floor,
        ood_passed=base_verdict.ood_passed,
        budget_ratio=base_verdict.budget_ratio,
        within_budget=base_verdict.within_budget,
        noop_detected=base_verdict.noop_detected,
        ungrounded_self_report_detected=base_verdict.ungrounded_self_report_detected,
        external_replication_verified=base_verdict.external_replication_verified,
        status=base_verdict.status,
        tau_label=base_verdict.tau_label,
        passed=base_verdict.passed,
        failure_codes=base_verdict.failure_codes,
        diagnostics_ptbr=base_verdict.diagnostics_ptbr,
        verdict_digest=digest,
    )
    return final_verdict.verify_fail_closed()


class AcalMultiSeedEvaluator:
    """Implementação canônica de `AblationVerdictEvaluatorProtocol` para suítes ACAL multi-seed."""

    def evaluate(
        self,
        pairs: Sequence[AblationSeedPair],
        *,
        config: AblationEvaluationConfig,
        ood_score: float | None = None,
        budget_ratio: float | None = None,
        external_replication_verified: bool = False,
    ) -> AblationVerdict:
        """Avalia pares multi-seed já coletados e devolve `AblationVerdict` verificado."""
        return evaluate_ablation_verdict(
            pairs,
            config=config,
            ood_score=ood_score,
            budget_ratio=budget_ratio,
            external_replication_verified=external_replication_verified,
        )

    def evaluate_candidate(
        self,
        candidate: AblatableCognitiveCandidate,
        *,
        seeds: Sequence[int],
        config: AblationEvaluationConfig,
        ood_score: float | None = None,
        budget_ratio: float | None = None,
        external_replication_verified: bool = False,
    ) -> AblationVerdict:
        """Executa `coupled` vs. `ablated` em todas as seeds e emite `AblationVerdict`."""
        pairs: list[AblationSeedPair] = []
        for seed in seeds:
            c_score, c_digest, c_report_active, c_claims = candidate.run_coupled(int(seed))
            (
                a_score,
                a_digest,
                lesion_applied,
                a_report_active,
                a_claims,
            ) = candidate.run_ablated(int(seed))
            pairs.append(
                AblationSeedPair(
                    seed=int(seed),
                    coupled_score=c_score,
                    ablated_score=a_score,
                    lesion_applied=lesion_applied,
                    coupled_state_digest=c_digest,
                    ablated_state_digest=a_digest,
                    coupled_self_report_active=c_report_active,
                    ablated_self_report_active=a_report_active,
                    self_report_claims=tuple((*c_claims, *a_claims)),
                )
            )
        return self.evaluate(
            pairs,
            config=config,
            ood_score=ood_score,
            budget_ratio=budget_ratio,
            external_replication_verified=external_replication_verified,
        )


class SelfModelAcalCandidate:
    """Candidato cognitivo ACAL real sobre `SelfModel` (AST + GWT/HOT) para ablação multi-seed."""

    def __init__(
        self,
        model_factory: Callable[[], SelfModel] = SelfModel,
        *,
        steps_per_seed: int = 8,
    ) -> None:
        self._model_factory = model_factory
        self._steps_per_seed = max(2, int(steps_per_seed))

    def _run_trajectory(
        self,
        model: SelfModel,
        seed: int,
    ) -> tuple[float, str, bool, tuple[str, ...]]:
        rng = np.random.default_rng(seed)
        confidences: list[float] = []
        digest_chunks: list[dict[str, Any]] = []
        any_schema_active = False

        for step in range(self._steps_per_seed):
            saliences = rng.uniform(0.25, 0.95, size=3)
            items = [
                {
                    "signal_id": f"acal-s{seed}-t{step}-c{idx}",
                    "kind": f"sig-{idx}",
                    "value": f"channel_{idx}",
                    "salience": float(saliences[idx]),
                    "noise_level": float(rng.uniform(0.05, 0.25)),
                }
                for idx in range(3)
            ]
            model.broadcast(items)
            report = model.metacognitive_self_report()
            if report["schema_active"]:
                any_schema_active = True
            conf_bps = report["process_confidence_bps"]
            confidences.append(0.0 if conf_bps is None else float(conf_bps) / 10_000.0)
            digest_chunks.append(
                {
                    "focus": report["reported_focus_id"],
                    "scope": report["modeling_scope"],
                    "conf": conf_bps,
                    "schema_active": report["schema_active"],
                    "step": step,
                }
            )

        score = round(statistics.fmean(confidences), 6)
        state_digest = _canonical_digest({"seed": seed, "trajectory": digest_chunks})
        claims = (f"modeling_scope={model.modeling_scope}", "no_phenomenal_claim")
        return score, state_digest, any_schema_active, claims

    def run_coupled(self, seed: int) -> tuple[float, str, bool, tuple[str, ...]]:
        """Executa o `SelfModel` íntegro na semente especificada."""
        model = self._model_factory()
        return self._run_trajectory(model, seed)

    def run_ablated(self, seed: int) -> tuple[float, str, bool, bool, tuple[str, ...]]:
        """Executa o `SelfModel` sob lesão explícita de AST + metacognição."""
        model = self._model_factory()
        ast_res = model.lesion_attention_schema()
        meta_res = model.lesion_metacognition()
        lesion_applied = bool(ast_res.get("applied", False) and meta_res.get("applied", False))
        score, state_digest, schema_active, claims = self._run_trajectory(model, seed)
        return score, state_digest, lesion_applied, schema_active, claims


def run_self_model_acal_ablation(
    *,
    seeds: Sequence[int] = tuple(101 + i * 7 for i in range(20)),
    model_factory: Callable[[], SelfModel] = SelfModel,
    steps_per_seed: int = 8,
    min_seeds: int = DEFAULT_MIN_ACAL_SEEDS,
    ood_score: float | None = None,
    min_ood_score: float | None = None,
    budget_ratio: float | None = None,
    require_external_replication: bool = True,
) -> AblationVerdict:
    """Executa a suíte ACAL multi-seed real (`n >= 5`) sobre `SelfModel` e retorna `AblationVerdict`."""
    config = AblationEvaluationConfig(
        protocol_id="acal-self-model-ast-gwt-hot-v1",
        lesion_target="lesion_attention_schema+lesion_metacognition",
        min_seeds=min_seeds,
        min_ood_score=min_ood_score,
        require_external_replication=require_external_replication,
    )
    evaluator = AcalMultiSeedEvaluator()
    candidate = SelfModelAcalCandidate(model_factory=model_factory, steps_per_seed=steps_per_seed)
    return evaluator.evaluate_candidate(
        candidate,
        seeds=seeds,
        config=config,
        ood_score=ood_score,
        budget_ratio=budget_ratio,
        external_replication_verified=False,
    )


def evaluate_ood_episodes_ablation(
    ood_episodes: Sequence[Any],
    *,
    protocol_id: str = "agi-def-01-ood-acal-ablation-v1",
    lesion_target: str = "ewc_lambda=0+lesion_attention_schema+lesion_metacognition",
    min_seeds: int = DEFAULT_MIN_ACAL_SEEDS,
    alpha: float = DEFAULT_ACAL_ALPHA,
    min_degradation: float = DEFAULT_MIN_DEGRADATION,
    min_ood_score: float = DEFAULT_MIN_OOD_FLOOR,
    max_budget_ratio: float = DEFAULT_MAX_BUDGET_RATIO,
    ood_score: float | None = None,
    budget_ratio: float | None = None,
    require_external_replication: bool = True,
    external_replication_verified: bool = False,
) -> AblationVerdict:
    """Constrói `AblationVerdict` a partir dos episódios OOD pareados do harness `AGI-DEF-01`.

    Contrato fail-closed para `lesion_applied`: cada episódio na condição ``baseline`` deve
    cumprir `OodBaselineEpisodeMetadata`, confirmando explicitamente
    ``metadata["lesion_applied"] is True`` (booleano estrito). Quando a chave está ausente ou
    contém valor não booleano (ex.: `"false"`, `"true"`, `1`, `None`), assume-se
    ``lesion_applied = False``, acionando rejeição ``REJECTED_NOOP_ABLATION``
    (``NOOP_ABLATION_FLAG``).
    """
    by_seed_cand: dict[int, Any] = {}
    by_seed_base: dict[int, Any] = {}
    for ep in ood_episodes:
        if getattr(ep, "condition", None) == "candidate":
            by_seed_cand[int(ep.seed)] = ep
        elif getattr(ep, "condition", None) == "baseline":
            by_seed_base[int(ep.seed)] = ep

    common_seeds = sorted(set(by_seed_cand.keys()) & set(by_seed_base.keys()))
    pairs: list[AblationSeedPair] = []
    for seed in common_seeds:
        c_ep = by_seed_cand[seed]
        b_ep = by_seed_base[seed]
        c_meta = getattr(c_ep, "metadata", {}) or {}
        b_meta = getattr(b_ep, "metadata", {}) or {}
        lesion_applied = b_meta.get("lesion_applied") is True
        c_report_active = bool(
            c_meta.get("self_report_active", float(c_meta.get("meta_tracking_accuracy", 0.0)) > 0.0)
        )
        b_report_active = bool(
            b_meta.get("self_report_active", float(b_meta.get("meta_tracking_accuracy", 0.0)) > 0.0)
        )
        c_claims = tuple(c_meta.get("self_report_claims", ()))
        b_claims = tuple(b_meta.get("self_report_claims", ()))
        pairs.append(
            AblationSeedPair(
                seed=seed,
                coupled_score=float(c_ep.score),
                ablated_score=float(b_ep.score),
                lesion_applied=lesion_applied,
                coupled_state_digest=str(c_ep.state_digest),
                ablated_state_digest=str(b_ep.state_digest),
                coupled_self_report_active=c_report_active,
                ablated_self_report_active=b_report_active,
                self_report_claims=tuple((*c_claims, *b_claims)),
            )
        )

    effective_ood = (
        ood_score
        if ood_score is not None
        else (round(statistics.fmean(pair.coupled_score for pair in pairs), 6) if pairs else None)
    )
    config = AblationEvaluationConfig(
        protocol_id=protocol_id,
        lesion_target=lesion_target,
        min_seeds=max(DEFAULT_MIN_ACAL_SEEDS, int(min_seeds)),
        alpha=alpha,
        min_degradation=min_degradation,
        min_ood_score=max(DEFAULT_MIN_OOD_FLOOR, float(min_ood_score)),
        max_budget_ratio=max_budget_ratio,
        require_external_replication=require_external_replication,
    )
    return evaluate_ablation_verdict(
        pairs,
        config=config,
        ood_score=effective_ood,
        budget_ratio=budget_ratio,
        external_replication_verified=external_replication_verified,
    )
