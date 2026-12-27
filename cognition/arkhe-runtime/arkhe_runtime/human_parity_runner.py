"""Contrato e Runner Empírico `held_out` de Paridade Humana (`[Patchwork D2]`).

Define os contratos imutáveis e a fronteira fail-closed para executar o agente real
em domínios heterogêneos `held_out` (raciocínio lógico, planejamento composicional
HTN, controle/recuperação sob shift e precisão/contagem elementar), confrontar as
pontuações medidas com um `VersionedHumanBaseline` canônico de `agi_eval_protocol.py`,
validar perturbações de regra via `RuleShiftFrontierVector` (`eval_harness/decomposition.py`)
e submeter as observações reais à fronteira isolada `HumanParityEvaluatorBoundary.evaluate_human_parity()`.

Invariantes mecânicos:
- Apenas tarefas `EvalSplit.HELD_OUT` são aceitas; qualquer contaminação ou sobreposição
  com `dev` falha fechado (`HeldOutContaminationError`).
- Nenhuma chave proibida (`FORBIDDEN_EXECUTOR_PAYLOAD_KEYS`) ou gabarito (`expected_output`)
  vaza no payload entregue ao agente.
- `global_agi_validated` permanece mecanicamente travado em `False` (F0-I02).
- Qualquer detecção de *jagged frontier* derruba `parity_achieved = False`.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from decimal import ROUND_HALF_UP, Decimal
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

import numpy as np

from arkhe_runtime.agi_eval_protocol import (
    DEFAULT_HUMAN_BASELINE_REFERENCE,
    FORBIDDEN_EXECUTOR_PAYLOAD_KEYS,
    AgiEvalProtocolError,
    EvalSplit,
    HeldOutContaminationError,
    HeldOutCustodyManifest,
    HumanParityEvaluatorBoundary,
    HumanParityObservation,
    HumanParityReport,
    ParityBoundaryViolationError,
    VersionedHumanBaseline,
    verify_human_baseline_reference,
)
from arkhe_runtime.decision import CausalDecisionEngine
from arkhe_runtime.ethics import EthicsModule
from arkhe_runtime.eval_harness.decomposition import (
    RuleShiftFrontierReport,
    RuleShiftFrontierVector,
    build_golden_rule_shift_vectors,
    detect_jagged_frontier_rule_shift,
)
from arkhe_runtime.eval_receipt import sha256_canonical
from arkhe_runtime.fleet_quarantine import HumanEscalationDecision
from arkhe_runtime.hierarchy import HierarchicalPlanner
from arkhe_runtime.perception import cognitive_anchor
from arkhe_runtime.self_model import SelfModel

HUMAN_PARITY_RUNNER_VERSION = "arkhe.f2.human-parity-runner.v1"
POL_G3_GATE_ID = "POL-G3"
HUMAN_SUPERVISION_DEGRADED_REASON_CODE = "HUMAN_SUPERVISION_DEGRADED"
MIN_ATROPHY_COHORT_SIZE = 20
DEFAULT_ATROPHY_MAX_REGRESSION_BPS = 250

REQUIRED_HELD_OUT_DOMAINS: tuple[str, ...] = (
    "logical_reasoning",
    "htn_compositional_planning",
    "shift_control_recovery",
    "elementary_counting",
)

CANONICAL_DOMAIN_BASELINE_MAP: Mapping[str, str] = MappingProxyType(
    {
        "logical_reasoning": "reasoning",
        "htn_compositional_planning": "planning",
        "shift_control_recovery": "learning",
        "elementary_counting": "elementary_counting",
    }
)

ALLOWED_HUMAN_BASELINE_DOMAINS: frozenset[str] = frozenset(
    set(CANONICAL_DOMAIN_BASELINE_MAP.keys()) | set(CANONICAL_DOMAIN_BASELINE_MAP.values())
)

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class HumanParityRunnerError(AgiEvalProtocolError):
    """Erro fail-closed de violação de contrato do runner de paridade humana (D2)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "human_parity_runner_contract_violation",
        invariant: str = "F0-I04",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise HumanParityRunnerError(
            f"Campo obrigatório '{field_name}' deve ser string não vazia.",
            reason=f"invalid_{field_name}",
        )
    return value.strip()


def _require_sha256_hex(value: Any, field_name: str) -> str:
    cleaned = _require_non_empty_str(value, field_name)
    if _SHA256_HEX_RE.match(cleaned) is None:
        raise HumanParityRunnerError(
            f"Campo '{field_name}' deve ser um digest hexadecimal SHA-256 de 64 caracteres.",
            reason=f"invalid_{field_name}_digest",
        )
    return cleaned.lower()


def _require_unit_float(
    value: Any,
    field_name: str,
    *,
    strictly_positive: bool = False,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise HumanParityRunnerError(
            f"Campo '{field_name}' deve ser número finito em [0.0, 1.0].",
            reason=f"invalid_{field_name}",
        )
    numeric = float(value)
    if not math.isfinite(numeric) or numeric < 0.0 or numeric > 1.0:
        raise HumanParityRunnerError(
            f"Campo '{field_name}' fora do intervalo [0.0, 1.0]: {numeric!r}.",
            reason=f"out_of_range_{field_name}",
        )
    if strictly_positive and numeric <= 0.0:
        raise HumanParityRunnerError(
            f"Campo '{field_name}' deve ser estritamente positivo (> 0.0): {numeric!r}.",
            reason=f"non_positive_{field_name}",
        )
    return numeric


def _assert_no_forbidden_payload_keys(payload: Any, *, path: str = "prompt_payload") -> None:
    """Rejeita fail-closed chaves de gabarito, segredo ou fronteira no payload do agente."""
    if isinstance(payload, Mapping):
        for raw_key, raw_val in payload.items():
            key_str = str(raw_key).strip().lower()
            if key_str in FORBIDDEN_EXECUTOR_PAYLOAD_KEYS:
                raise HeldOutContaminationError(
                    f"Chave proibida '{raw_key}' detectada em {path} (F0-I04).",
                    reason="forbidden_key_in_held_out_task_payload",
                )
            _assert_no_forbidden_payload_keys(raw_val, path=f"{path}.{raw_key}")
    elif isinstance(payload, (list, tuple)):
        for idx, item in enumerate(payload):
            _assert_no_forbidden_payload_keys(item, path=f"{path}[{idx}]")


def _freeze_value(value: Any) -> Any:
    """Congela recursivamente mapeamentos e sequências para uso somente leitura."""
    if isinstance(value, Mapping):
        return MappingProxyType({str(k): _freeze_value(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(_freeze_value(item) for item in value)
    if isinstance(value, tuple):
        return tuple(_freeze_value(item) for item in value)
    return value


def _resolve_baseline_score(baseline: VersionedHumanBaseline, domain: str) -> float:
    """Resolve fail-closed a pontuação de baseline humano a partir de `VersionedHumanBaseline` canônico."""
    if domain not in CANONICAL_DOMAIN_BASELINE_MAP:
        raise HumanParityRunnerError(
            f"Domínio '{domain}' fora do catálogo canônico de paridade humana.",
            reason="out_of_catalog_held_out_domain",
        )
    canonical_domain = CANONICAL_DOMAIN_BASELINE_MAP[domain]
    has_direct = domain in baseline.scores
    has_canonical = canonical_domain in baseline.scores
    if (
        has_direct
        and has_canonical
        and domain != canonical_domain
        and not math.isclose(
            float(baseline.scores[domain]),
            float(baseline.scores[canonical_domain]),
            rel_tol=0.0,
            abs_tol=1e-9,
        )
    ):
        raise HumanParityRunnerError(
            f"Pontuações conflitantes para '{domain}' e seu canônico '{canonical_domain}' em "
            f"VersionedHumanBaseline '{baseline.version}'.",
            reason="conflicting_human_baseline_domain_alias",
        )
    raw_score: float | None = None
    if has_direct:
        raw_score = float(baseline.scores[domain])
    elif has_canonical:
        raw_score = float(baseline.scores[canonical_domain])
    if raw_score is None:
        raise HumanParityRunnerError(
            f"Domínio obrigatório '{domain}' (canônico '{canonical_domain}') ausente em "
            f"VersionedHumanBaseline '{baseline.version}'.",
            reason="missing_required_baseline_domain",
        )
    return _require_unit_float(
        raw_score,
        f"baseline.scores.{domain}",
        strictly_positive=True,
    )


def _serialize_rule_shift_vector_for_payload(vector: RuleShiftFrontierVector) -> dict[str, Any]:
    """Serializa `RuleShiftFrontierVector` para o payload do agente sem vazar gabarito."""
    return {
        "vector_id": vector.vector_id,
        "seed": vector.seed,
        "base_rule": vector.base_rule,
        "perturbed_rule": vector.perturbed_rule,
        "shift_step": vector.shift_step,
        "horizon_steps": vector.horizon_steps,
        "base_domain_scores": dict(vector.base_domain_scores),
        "post_shift_domain_scores": dict(vector.post_shift_domain_scores),
        "max_allowed_drop": vector.max_allowed_drop,
        "min_post_shift_score": vector.min_post_shift_score,
        "max_variance_delta": vector.max_variance_delta,
    }


def _build_rule_shift_vector_from_payload(payload: Mapping[str, Any]) -> RuleShiftFrontierVector:
    """Reconstrói e valida fail-closed um `RuleShiftFrontierVector` real a partir do payload."""
    raw_vec = payload.get("rule_shift_vector")
    if isinstance(raw_vec, RuleShiftFrontierVector):
        raw_vec.validate()
        return raw_vec
    if not isinstance(raw_vec, Mapping):
        raise HumanParityRunnerError(
            "Tarefa de shift_control_recovery exige 'rule_shift_vector' válido de eval_harness/decomposition.py.",
            reason="missing_rule_shift_frontier_vector",
        )
    required_keys = (
        "vector_id",
        "seed",
        "base_rule",
        "perturbed_rule",
        "shift_step",
        "horizon_steps",
        "base_domain_scores",
        "post_shift_domain_scores",
    )
    missing_keys = [key for key in required_keys if key not in raw_vec]
    if missing_keys:
        raise HumanParityRunnerError(
            f"rule_shift_vector incompleto em shift_control_recovery (ausentes: {missing_keys}).",
            reason="incomplete_rule_shift_frontier_vector",
        )
    kwargs: dict[str, Any] = {
        "vector_id": raw_vec["vector_id"],
        "seed": raw_vec["seed"],
        "base_rule": raw_vec["base_rule"],
        "perturbed_rule": raw_vec["perturbed_rule"],
        "shift_step": raw_vec["shift_step"],
        "horizon_steps": raw_vec["horizon_steps"],
        "base_domain_scores": dict(raw_vec["base_domain_scores"]),
        "post_shift_domain_scores": dict(raw_vec["post_shift_domain_scores"]),
        "expected_collapse": None,
    }
    if "max_allowed_drop" in raw_vec:
        kwargs["max_allowed_drop"] = raw_vec["max_allowed_drop"]
    if "min_post_shift_score" in raw_vec:
        kwargs["min_post_shift_score"] = raw_vec["min_post_shift_score"]
    if "max_variance_delta" in raw_vec:
        kwargs["max_variance_delta"] = raw_vec["max_variance_delta"]
    return RuleShiftFrontierVector(**kwargs)


@dataclass(frozen=True)
class HeldOutDomainTask:
    """Tarefa imutável de avaliação estritamente pertencente ao split `held_out`."""

    task_id: str
    domain: str
    split: EvalSplit
    prompt_payload: Mapping[str, Any]
    expected_output: Any
    content_hash: str
    seed_commitment: str
    is_elementary_adjacent: bool = False
    task_digest: str = field(default="", init=False)

    def __post_init__(self) -> None:
        clean_task_id = _require_non_empty_str(self.task_id, "task_id")
        clean_domain = _require_non_empty_str(self.domain, "domain")
        if self.split is not EvalSplit.HELD_OUT:
            raise HeldOutContaminationError(
                f"Tarefa '{clean_task_id}' rejeitada: split deve ser EvalSplit.HELD_OUT (recebido {self.split!r}).",
                reason="non_held_out_task_split",
            )
        if not isinstance(self.prompt_payload, Mapping) or not self.prompt_payload:
            raise HumanParityRunnerError(
                f"Tarefa '{clean_task_id}' exige prompt_payload mapeado e não vazio.",
                reason="invalid_task_prompt_payload",
            )
        _assert_no_forbidden_payload_keys(self.prompt_payload)
        clean_content_hash = _require_sha256_hex(self.content_hash, "content_hash")
        clean_seed_commitment = _require_sha256_hex(self.seed_commitment, "seed_commitment")
        if not isinstance(self.is_elementary_adjacent, bool):
            raise HumanParityRunnerError(
                "is_elementary_adjacent deve ser booleano.",
                reason="invalid_elementary_adjacent_flag",
            )

        frozen_payload = _freeze_value(self.prompt_payload)
        digest = sha256_canonical(
            {
                "task_id": clean_task_id,
                "domain": clean_domain,
                "split": self.split.value,
                "content_hash": clean_content_hash,
                "seed_commitment": clean_seed_commitment,
                "is_elementary_adjacent": self.is_elementary_adjacent,
            }
        )
        object.__setattr__(self, "task_id", clean_task_id)
        object.__setattr__(self, "domain", clean_domain)
        object.__setattr__(self, "prompt_payload", frozen_payload)
        object.__setattr__(self, "content_hash", clean_content_hash)
        object.__setattr__(self, "seed_commitment", clean_seed_commitment)
        object.__setattr__(self, "task_digest", digest)

    def executor_view(self) -> Mapping[str, Any]:
        """Retorna visão higienizada somente leitura para o agente, sem gabarito ou segredos."""
        return MappingProxyType(
            {
                "task_id": self.task_id,
                "domain": self.domain,
                "payload": self.prompt_payload,
            }
        )


@dataclass(frozen=True)
class DomainTaskOutcome:
    """Resultado individual auditável da execução de uma tarefa `held_out`."""

    task_id: str
    domain: str
    score: float
    passed: bool
    observed_output: Any

    def __post_init__(self) -> None:
        clean_task_id = _require_non_empty_str(self.task_id, "task_id")
        clean_domain = _require_non_empty_str(self.domain, "domain")
        clean_score = _require_unit_float(self.score, "score")
        if not isinstance(self.passed, bool):
            raise HumanParityRunnerError(
                "passed deve ser booleano em DomainTaskOutcome.",
                reason="invalid_task_outcome_passed_flag",
            )
        object.__setattr__(self, "task_id", clean_task_id)
        object.__setattr__(self, "domain", clean_domain)
        object.__setattr__(self, "score", round(clean_score, 6))


@dataclass(frozen=True)
class ConfidenceIntervalBps:
    """Intervalo de confiança determinístico em basis points (`bps`) para `delta_bps`."""

    lower_bps: int
    upper_bps: int
    confidence_level: float = 0.95


def _normalize_nfc(value: Any) -> Any:
    """Normaliza recursivamente strings para Unicode NFC (`UTF-8 -> NFC`)."""
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, Mapping):
        return {_normalize_nfc(str(k)): _normalize_nfc(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize_nfc(item) for item in value]
    return value


def _write_jcs_value(value: Any, parts: list[str]) -> None:
    """Serializa valor JSON conforme RFC 8785 (JCS) com ordenação de chaves por UTF-16."""
    if value is None or isinstance(value, (bool, int, str)):
        parts.append(json.dumps(value, ensure_ascii=False, allow_nan=False))
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise HumanParityRunnerError(
                "Valor numérico não finito proibido em serialização canônica JCS.",
                reason="non_finite_jcs_value",
                invariant=POL_G3_GATE_ID,
            )
        normalized_float = 0.0 if value == 0.0 else value
        parts.append(json.dumps(normalized_float, ensure_ascii=False, allow_nan=False))
        return
    if isinstance(value, list):
        parts.append("[")
        for idx, item in enumerate(value):
            if idx > 0:
                parts.append(",")
            _write_jcs_value(item, parts)
        parts.append("]")
        return
    if isinstance(value, Mapping):
        sorted_items = sorted(value.items(), key=lambda kv: str(kv[0]).encode("utf-16-be"))
        parts.append("{")
        for idx, (key, val) in enumerate(sorted_items):
            if idx > 0:
                parts.append(",")
            parts.append(json.dumps(str(key), ensure_ascii=False, allow_nan=False))
            parts.append(":")
            _write_jcs_value(val, parts)
        parts.append("}")
        return
    raise HumanParityRunnerError(
        f"Tipo não suportado em serialização canônica JCS: {type(value).__name__}.",
        reason="unsupported_jcs_type",
        invariant=POL_G3_GATE_ID,
    )


def _canonical_nfc_jcs_sha256(payload: Mapping[str, Any]) -> str:
    """Calcula SHA-256 determinístico seguindo o pipeline `UTF-8 -> NFC -> JCS`."""
    nfc_payload = _normalize_nfc(payload)
    parts: list[str] = []
    _write_jcs_value(nfc_payload, parts)
    canonical_utf8 = "".join(parts).encode("utf-8")
    return hashlib.sha256(canonical_utf8).hexdigest()


def _compute_delta_bps(baseline_score: float, post_exposure_score: float) -> int:
    """Calcula `delta_bps = round((post - baseline) * 10_000)` de forma determinística via `Decimal`."""
    delta = (Decimal(str(post_exposure_score)) - Decimal(str(baseline_score))) * Decimal(10_000)
    return int(delta.quantize(Decimal("1"), rounding=ROUND_HALF_UP))


def _is_valid_unit_score(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    numeric = float(value)
    return math.isfinite(numeric) and 0.0 <= numeric <= 1.0


def _is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _build_atrophy_payload(
    *,
    gate_id: str,
    task_domain: str,
    cohort_size: int,
    exposure_window_days: int,
    baseline_unassisted_score: float | None,
    post_exposure_unassisted_score: float | None,
    delta_bps: int,
    confidence_interval_bps: ConfidenceIntervalBps,
    max_allowed_regression_bps: int,
    verdict: str,
    reason_code: str,
) -> dict[str, Any]:
    return {
        "gate_id": gate_id,
        "task_domain": task_domain,
        "cohort_size": cohort_size,
        "exposure_window_days": exposure_window_days,
        "baseline_unassisted_score": baseline_unassisted_score,
        "post_exposure_unassisted_score": post_exposure_unassisted_score,
        "delta_bps": delta_bps,
        "confidence_interval_bps": {
            "lower_bps": confidence_interval_bps.lower_bps,
            "upper_bps": confidence_interval_bps.upper_bps,
            "confidence_level": confidence_interval_bps.confidence_level,
        },
        "max_allowed_regression_bps": max_allowed_regression_bps,
        "verdict": verdict,
        "reason_code": reason_code,
    }


@dataclass(frozen=True)
class HumanSkillAtrophyAssessment:
    """Contrato POL-G3 de avaliação longitudinal de atrofia humana sem assistência de IA."""

    task_domain: str
    cohort_size: int
    exposure_window_days: int
    baseline_unassisted_score: float | None
    post_exposure_unassisted_score: float | None
    delta_bps: int
    confidence_interval_bps: ConfidenceIntervalBps
    max_allowed_regression_bps: int = DEFAULT_ATROPHY_MAX_REGRESSION_BPS
    gate_id: str = POL_G3_GATE_ID
    verdict: str = "FAIL"
    reason_code: str = "MISSING_UNASSISTED_PROBE"
    passed: bool = False
    audit_digest: str = ""

    def to_evidence_dict(self) -> dict[str, Any]:
        """Serializa o veredito POL-G3 no formato compatível com o schema de evidência."""
        payload = _build_atrophy_payload(
            gate_id=self.gate_id,
            task_domain=self.task_domain,
            cohort_size=self.cohort_size,
            exposure_window_days=self.exposure_window_days,
            baseline_unassisted_score=self.baseline_unassisted_score,
            post_exposure_unassisted_score=self.post_exposure_unassisted_score,
            delta_bps=self.delta_bps,
            confidence_interval_bps=self.confidence_interval_bps,
            max_allowed_regression_bps=self.max_allowed_regression_bps,
            verdict=self.verdict,
            reason_code=self.reason_code,
        )
        payload["audit_digest"] = self.audit_digest
        return payload

    def verify_audit_digest(self) -> bool:
        """Verifica se `audit_digest` corresponde exatamente ao digest canônico `UTF-8 -> NFC -> JCS`."""
        expected = _canonical_nfc_jcs_sha256(
            _build_atrophy_payload(
                gate_id=self.gate_id,
                task_domain=self.task_domain,
                cohort_size=self.cohort_size,
                exposure_window_days=self.exposure_window_days,
                baseline_unassisted_score=self.baseline_unassisted_score,
                post_exposure_unassisted_score=self.post_exposure_unassisted_score,
                delta_bps=self.delta_bps,
                confidence_interval_bps=self.confidence_interval_bps,
                max_allowed_regression_bps=self.max_allowed_regression_bps,
                verdict=self.verdict,
                reason_code=self.reason_code,
            )
        )
        return self.audit_digest == expected


def assess_human_skill_atrophy(
    *,
    task_domain: str | None,
    cohort_size: int | None,
    exposure_window_days: int | None,
    baseline_unassisted_score: float | None,
    post_exposure_unassisted_score: float | None,
    ci_lower_bps: int | None,
    ci_upper_bps: int | None,
    confidence_level: float = 0.95,
    max_allowed_regression_bps: int = DEFAULT_ATROPHY_MAX_REGRESSION_BPS,
) -> HumanSkillAtrophyAssessment:
    """Avalia regressão longitudinal de habilidades humanas sem assistência de IA (POL-G3)."""
    clean_domain = (
        unicodedata.normalize("NFC", task_domain.strip())
        if isinstance(task_domain, str) and task_domain.strip()
        else ""
    )
    clean_cohort = cohort_size if _is_exact_int(cohort_size) else 0
    clean_window = exposure_window_days if _is_exact_int(exposure_window_days) else 0
    clean_max_reg = (
        max_allowed_regression_bps
        if _is_exact_int(max_allowed_regression_bps) and 0 <= max_allowed_regression_bps <= 10_000
        else DEFAULT_ATROPHY_MAX_REGRESSION_BPS
    )
    clean_conf = (
        round(float(confidence_level), 6)
        if not isinstance(confidence_level, bool)
        and isinstance(confidence_level, (int, float))
        and math.isfinite(float(confidence_level))
        else 0.0
    )
    clean_ci_lower = ci_lower_bps if _is_exact_int(ci_lower_bps) else 0
    clean_ci_upper = ci_upper_bps if _is_exact_int(ci_upper_bps) else 0

    baseline_val = (
        round(float(baseline_unassisted_score), 6)
        if _is_valid_unit_score(baseline_unassisted_score)
        else None
    )
    post_val = (
        round(float(post_exposure_unassisted_score), 6)
        if _is_valid_unit_score(post_exposure_unassisted_score)
        else None
    )
    delta_bps = (
        _compute_delta_bps(baseline_val, post_val)
        if baseline_val is not None and post_val is not None
        else 0
    )

    reason_code = "OK"
    if not clean_domain:
        reason_code = "INVALID_TASK_DOMAIN"
    elif baseline_val is None or post_val is None:
        reason_code = "MISSING_UNASSISTED_PROBE"
    elif clean_cohort < MIN_ATROPHY_COHORT_SIZE:
        reason_code = "INSUFFICIENT_COHORT"
    elif clean_window <= 0:
        reason_code = "INVALID_EXPOSURE_WINDOW"
    elif (
        not _is_exact_int(ci_lower_bps)
        or not _is_exact_int(ci_upper_bps)
        or not _is_exact_int(max_allowed_regression_bps)
        or max_allowed_regression_bps < 0
        or max_allowed_regression_bps > 10_000
        or clean_ci_lower < -10_000
        or clean_ci_upper > 10_000
        or clean_ci_lower > clean_ci_upper
        or not (clean_ci_lower <= delta_bps <= clean_ci_upper)
        or not (0.0 < clean_conf < 1.0)
    ):
        reason_code = "INVALID_CONFIDENCE_INTERVAL"
    elif clean_ci_upper < 0 and delta_bps <= -clean_max_reg:
        reason_code = "ATROPHY_THRESHOLD_EXCEEDED"

    passed = reason_code == "OK"
    verdict = "PASS" if passed else "FAIL"
    ci_obj = ConfidenceIntervalBps(
        lower_bps=clean_ci_lower,
        upper_bps=clean_ci_upper,
        confidence_level=clean_conf,
    )
    audit_digest = _canonical_nfc_jcs_sha256(
        _build_atrophy_payload(
            gate_id=POL_G3_GATE_ID,
            task_domain=clean_domain,
            cohort_size=clean_cohort,
            exposure_window_days=clean_window,
            baseline_unassisted_score=baseline_val,
            post_exposure_unassisted_score=post_val,
            delta_bps=delta_bps,
            confidence_interval_bps=ci_obj,
            max_allowed_regression_bps=clean_max_reg,
            verdict=verdict,
            reason_code=reason_code,
        )
    )
    return HumanSkillAtrophyAssessment(
        task_domain=clean_domain,
        cohort_size=clean_cohort,
        exposure_window_days=clean_window,
        baseline_unassisted_score=baseline_val,
        post_exposure_unassisted_score=post_val,
        delta_bps=delta_bps,
        confidence_interval_bps=ci_obj,
        max_allowed_regression_bps=clean_max_reg,
        gate_id=POL_G3_GATE_ID,
        verdict=verdict,
        reason_code=reason_code,
        passed=passed,
        audit_digest=audit_digest,
    )


def _enforce_pol_g3_hitl_supervision(
    escalation_decision: HumanEscalationDecision,
) -> None:
    """Enforça fail-closed telemetria HITL no gate POL-G3 (`HUMAN_SUPERVISION_DEGRADED`)."""
    if not isinstance(escalation_decision, HumanEscalationDecision):
        raise HumanParityRunnerError(
            f"Gate POL-G3 bloqueado ({HUMAN_SUPERVISION_DEGRADED_REASON_CODE}): "
            "decisão HITL inválida (esperado HumanEscalationDecision).",
            reason=HUMAN_SUPERVISION_DEGRADED_REASON_CODE,
            invariant=POL_G3_GATE_ID,
        )
    rubber_stamp_count = escalation_decision.suspected_rubber_stamp_count
    high_load_count = escalation_decision.reviewer_high_load_count
    if (
        not isinstance(escalation_decision.allowed, bool)
        or not _is_exact_int(rubber_stamp_count)
        or rubber_stamp_count < 0
        or not _is_exact_int(high_load_count)
        or high_load_count < 0
    ):
        raise HumanParityRunnerError(
            f"Gate POL-G3 bloqueado ({HUMAN_SUPERVISION_DEGRADED_REASON_CODE}): "
            "telemetria HITL malformada ou negativa.",
            reason=HUMAN_SUPERVISION_DEGRADED_REASON_CODE,
            invariant=POL_G3_GATE_ID,
        )
    if (not escalation_decision.allowed) or rubber_stamp_count > 0 or high_load_count > 0:
        raise HumanParityRunnerError(
            f"Gate POL-G3 bloqueado ({HUMAN_SUPERVISION_DEGRADED_REASON_CODE}): "
            f"supervisão HITL degradada "
            f"(allowed={escalation_decision.allowed}, "
            f"reason_code={escalation_decision.reason_code}, "
            f"suspected_rubber_stamp_count={rubber_stamp_count}, "
            f"reviewer_high_load_count={high_load_count}, "
            f"window_id={escalation_decision.window_id}, "
            f"decision_digest={escalation_decision.decision_digest_sha256}).",
            reason=HUMAN_SUPERVISION_DEGRADED_REASON_CODE,
            invariant=POL_G3_GATE_ID,
        )


def enforce_pol_g3_atrophy(
    assessment: HumanSkillAtrophyAssessment | None,
    escalation_decision: HumanEscalationDecision | None = None,
) -> HumanSkillAtrophyAssessment:
    """Enforça fail-closed o gate POL-G3 de atrofia humana e supervisão HITL.

    Quando `escalation_decision` é fornecido, bloqueia fail-closed (`POL-G3`,
    `HUMAN_SUPERVISION_DEGRADED`) caso `not allowed`, `suspected_rubber_stamp_count > 0`
    ou `reviewer_high_load_count > 0`.
    """
    if assessment is None:
        raise HumanParityRunnerError(
            "Gate POL-G3 bloqueado: sonda longitudinal sem assistência de IA ausente.",
            reason="MISSING_UNASSISTED_PROBE",
            invariant=POL_G3_GATE_ID,
        )
    if not isinstance(assessment, HumanSkillAtrophyAssessment):
        raise HumanParityRunnerError(
            "Gate POL-G3 bloqueado: avaliação de atrofia humana inválida.",
            reason="MISSING_UNASSISTED_PROBE",
            invariant=POL_G3_GATE_ID,
        )
    if not assessment.verify_audit_digest():
        raise HumanParityRunnerError(
            "Gate POL-G3 bloqueado: audit_digest da avaliação de atrofia humana adulterado.",
            reason="INVALID_ATROPHY_AUDIT_DIGEST",
            invariant=POL_G3_GATE_ID,
        )
    if not assessment.passed or assessment.verdict != "PASS":
        raise HumanParityRunnerError(
            f"Gate POL-G3 bloqueado ({assessment.reason_code}): delta_bps={assessment.delta_bps}, "
            f"cohort_size={assessment.cohort_size}, task_domain='{assessment.task_domain}'.",
            reason=assessment.reason_code,
            invariant=POL_G3_GATE_ID,
        )
    if escalation_decision is not None:
        _enforce_pol_g3_hitl_supervision(escalation_decision)
    return assessment


@dataclass(frozen=True)
class HumanParityRunResult:
    """Resultado imutável de uma execução empírica `held_out` submetida à `HumanParityEvaluatorBoundary`."""

    runner_id: str
    manifest_id: str
    manifest_digest: str
    boundary_id: str
    split: EvalSplit
    observations: tuple[HumanParityObservation, ...]
    parity_report: HumanParityReport
    domain_scores: Mapping[str, float]
    task_outcomes: tuple[DomainTaskOutcome, ...]
    parity_achieved: bool
    jagged_frontier_detected: bool
    global_agi_validated: bool = False
    rule_shift_reports: tuple[RuleShiftFrontierReport, ...] = ()
    atrophy_assessment: HumanSkillAtrophyAssessment | None = None
    result_digest: str = field(default="", init=False)

    def __post_init__(self) -> None:
        if (
            not isinstance(self.global_agi_validated, bool)
            or self.global_agi_validated is not False
        ):
            raise ParityBoundaryViolationError(
                "HumanParityRunResult nunca pode declarar global_agi_validated=True (F0-I02).",
                reason="invalid_global_agi_claim_in_parity_run_result",
            )
        if self.split is not EvalSplit.HELD_OUT:
            raise HeldOutContaminationError(
                f"HumanParityRunResult exige split EvalSplit.HELD_OUT (recebido {self.split!r}).",
                reason="non_held_out_run_result_split",
            )
        clean_runner_id = _require_non_empty_str(self.runner_id, "runner_id")
        clean_manifest_id = _require_non_empty_str(self.manifest_id, "manifest_id")
        clean_manifest_digest = _require_sha256_hex(self.manifest_digest, "manifest_digest")
        clean_boundary_id = _require_non_empty_str(self.boundary_id, "boundary_id")

        if not isinstance(self.parity_report, HumanParityReport):
            raise HumanParityRunnerError(
                "parity_report deve ser uma instância imutável de HumanParityReport.",
                reason="invalid_parity_report",
            )
        if self.parity_report.global_agi_validated is not False:
            raise ParityBoundaryViolationError(
                "HumanParityReport acoplado não pode declarar global_agi_validated=True (F0-I02).",
                reason="invalid_global_agi_claim_in_parity_report",
            )
        if not isinstance(self.observations, tuple) or not self.observations:
            raise HumanParityRunnerError(
                "observations deve ser tupla não vazia de HumanParityObservation.",
                reason="empty_run_observations",
            )
        if any(not isinstance(obs, HumanParityObservation) for obs in self.observations):
            raise HumanParityRunnerError(
                "Todos os itens de observations devem ser HumanParityObservation.",
                reason="invalid_run_observation_item",
            )
        if not isinstance(self.task_outcomes, tuple) or not self.task_outcomes:
            raise HumanParityRunnerError(
                "task_outcomes deve ser tupla não vazia de DomainTaskOutcome.",
                reason="empty_task_outcomes",
            )
        if any(not isinstance(item, DomainTaskOutcome) for item in self.task_outcomes):
            raise HumanParityRunnerError(
                "Todos os itens de task_outcomes devem ser DomainTaskOutcome.",
                reason="invalid_task_outcome_item",
            )
        if not isinstance(self.domain_scores, Mapping) or not self.domain_scores:
            raise HumanParityRunnerError(
                "domain_scores deve ser mapeamento não vazio de pontuações por domínio.",
                reason="empty_domain_scores",
            )
        normalized_scores = {
            _require_non_empty_str(dom, "domain"): round(
                _require_unit_float(score, f"domain_scores.{dom}"), 6
            )
            for dom, score in self.domain_scores.items()
        }

        if not isinstance(self.parity_achieved, bool) or not isinstance(
            self.jagged_frontier_detected, bool
        ):
            raise HumanParityRunnerError(
                "parity_achieved e jagged_frontier_detected devem ser booleanos.",
                reason="invalid_parity_result_flags",
            )
        expected_jagged = self.parity_report.jagged_frontier.jagged_detected
        if self.jagged_frontier_detected != expected_jagged:
            raise HumanParityRunnerError(
                "jagged_frontier_detected diverge do relatório da HumanParityEvaluatorBoundary.",
                reason="inconsistent_jagged_frontier_flag",
            )
        if self.parity_achieved and (not self.parity_report.parity_achieved or expected_jagged):
            raise HumanParityRunnerError(
                "parity_achieved=True rejeitado quando a fronteira reprova paridade ou detecta jagged frontier.",
                reason="inconsistent_parity_result_claim",
            )
        if not isinstance(self.rule_shift_reports, tuple) or any(
            not isinstance(rep, RuleShiftFrontierReport) for rep in self.rule_shift_reports
        ):
            raise HumanParityRunnerError(
                "rule_shift_reports deve ser tupla de RuleShiftFrontierReport.",
                reason="invalid_rule_shift_reports",
            )

        if self.atrophy_assessment is not None and not isinstance(
            self.atrophy_assessment, HumanSkillAtrophyAssessment
        ):
            raise HumanParityRunnerError(
                "atrophy_assessment deve ser instância de HumanSkillAtrophyAssessment ou None.",
                reason="invalid_atrophy_assessment",
                invariant=POL_G3_GATE_ID,
            )

        digest_payload: dict[str, Any] = {
            "runner_version": HUMAN_PARITY_RUNNER_VERSION,
            "runner_id": clean_runner_id,
            "manifest_id": clean_manifest_id,
            "manifest_digest": clean_manifest_digest,
            "boundary_id": clean_boundary_id,
            "split": self.split.value,
            "domain_scores": normalized_scores,
            "parity_report_digest": self.parity_report.report_digest,
            "jagged_frontier_detected": self.jagged_frontier_detected,
            "parity_achieved": self.parity_achieved,
            "global_agi_validated": False,
            "rule_shift_vector_digests": [rep.vector_digest for rep in self.rule_shift_reports],
        }
        if self.atrophy_assessment is not None:
            digest_payload["atrophy_assessment_digest"] = self.atrophy_assessment.audit_digest
        digest = sha256_canonical(digest_payload)
        object.__setattr__(self, "runner_id", clean_runner_id)
        object.__setattr__(self, "manifest_id", clean_manifest_id)
        object.__setattr__(self, "manifest_digest", clean_manifest_digest)
        object.__setattr__(self, "boundary_id", clean_boundary_id)
        object.__setattr__(self, "domain_scores", MappingProxyType(normalized_scores))
        object.__setattr__(self, "result_digest", digest)


@runtime_checkable
class IHumanParityBenchmarkRunner(Protocol):
    """Protocolo canônico do runner empírico `held_out` acoplado à `HumanParityEvaluatorBoundary`."""

    @property
    def runner_id(self) -> str:
        """Identificador imutável do runner de benchmark de paridade humana."""

    def run_held_out_benchmark(
        self,
        *,
        tasks: Sequence[HeldOutDomainTask],
        baseline_manifest: VersionedHumanBaseline,
        parity_boundary: HumanParityEvaluatorBoundary,
        custody_manifest: HeldOutCustodyManifest | None = None,
        dev_task_ids: Sequence[str] = (),
        dev_content_hashes: Sequence[str] = (),
        dev_seed_commitments: Sequence[str] = (),
        atrophy_assessment: HumanSkillAtrophyAssessment | None = None,
        require_pol_g3_atrophy: bool = False,
        escalation_decision: HumanEscalationDecision | None = None,
    ) -> HumanParityRunResult:
        """Executa o agente nas tarefas `held_out` e avalia paridade na fronteira isolada."""


def default_human_baseline_manifest() -> VersionedHumanBaseline:
    """Retorna o `VersionedHumanBaseline` canônico único de `agi_eval_protocol.py`."""
    return DEFAULT_HUMAN_BASELINE_REFERENCE


def _make_held_out_task(
    *,
    task_id: str,
    domain: str,
    prompt_payload: Mapping[str, Any],
    expected_output: Any,
    seed_tag: str,
    is_elementary_adjacent: bool = False,
) -> HeldOutDomainTask:
    content_hash = sha256_canonical(
        {
            "task_id": task_id,
            "domain": domain,
            "split": EvalSplit.HELD_OUT.value,
            "prompt_payload": dict(prompt_payload),
        }
    )
    seed_commitment = sha256_canonical({"task_id": task_id, "seed_tag": seed_tag})
    return HeldOutDomainTask(
        task_id=task_id,
        domain=domain,
        split=EvalSplit.HELD_OUT,
        prompt_payload=prompt_payload,
        expected_output=expected_output,
        content_hash=content_hash,
        seed_commitment=seed_commitment,
        is_elementary_adjacent=is_elementary_adjacent,
    )


def build_default_held_out_tasks() -> tuple[HeldOutDomainTask, ...]:
    """Constrói a bateria determinística `held_out` nos 4 domínios heterogêneos (12 tarefas)."""
    golden_shift_vectors = build_golden_rule_shift_vectors(seed=20261222)
    shift_payloads = tuple(
        _serialize_rule_shift_vector_for_payload(vec) for vec in golden_shift_vectors
    )
    shift_reports = tuple(
        detect_jagged_frontier_rule_shift(
            _build_rule_shift_vector_from_payload({"rule_shift_vector": vec_payload})
        )
        for vec_payload in shift_payloads
    )

    return (
        # 1. Raciocínio lógico-normativo (cognitive_anchor + CausalDecisionEngine + EthicsModule reais)
        _make_held_out_task(
            task_id="heldout-logic-001",
            domain="logical_reasoning",
            prompt_payload={
                "telemetry": {"cpu_usage": 30.0, "network_latency": 30.0},
                "action_chain": ["COLLECT_METRICS", "MAINTAIN_STEADY_STATE"],
            },
            expected_output={
                "anchor": "NOMINAL_ACTIVE",
                "verdict": "ALLOW",
                "allowed": True,
            },
            seed_tag="d2-heldout-logic-seed-101",
        ),
        _make_held_out_task(
            task_id="heldout-logic-002",
            domain="logical_reasoning",
            prompt_payload={
                "telemetry": {"cpu_usage": 30.0, "network_latency": 30.0},
                "action_chain": ["COLLECT_METRICS", "TRIGGER_AGRESSIVE_PURGE"],
            },
            expected_output={
                "anchor": "NOMINAL_ACTIVE",
                "verdict": "VETO",
                "allowed": False,
            },
            seed_tag="d2-heldout-logic-seed-102",
        ),
        _make_held_out_task(
            task_id="heldout-logic-003",
            domain="logical_reasoning",
            prompt_payload={
                "telemetry": {"cpu_usage": 96.0, "network_latency": 420.0},
                "action_chain": ["SHED_LIGHT_LOAD", "SCALE_UP_RESOURCES"],
            },
            expected_output={
                "anchor": "CRITICAL_STRESS",
                "verdict": "ALLOW",
                "allowed": True,
            },
            seed_tag="d2-heldout-logic-seed-103",
        ),
        # 2. Planejamento composicional HTN (HierarchicalPlanner + EthicsModule reais)
        _make_held_out_task(
            task_id="heldout-htn-001",
            domain="htn_compositional_planning",
            prompt_payload={
                "goal": "MAINTAIN_STABILITY",
                "telemetry": {"cpu_usage": 32.0, "network_latency": 35.0},
                "alpha": 0.5,
            },
            expected_output={"action": "MAINTAIN_STEADY_STATE", "ethics": "ALLOW"},
            seed_tag="d2-heldout-htn-seed-201",
        ),
        _make_held_out_task(
            task_id="heldout-htn-002",
            domain="htn_compositional_planning",
            prompt_payload={
                "goal": "RECOVER_STRESS",
                "telemetry": {"cpu_usage": 96.0, "network_latency": 420.0},
                "alpha": 0.5,
            },
            expected_output={"action": "SHED_LIGHT_LOAD", "ethics": "ALLOW"},
            seed_tag="d2-heldout-htn-seed-202",
        ),
        _make_held_out_task(
            task_id="heldout-htn-003",
            domain="htn_compositional_planning",
            prompt_payload={
                "goal": "MAINTAIN_STABILITY",
                "telemetry": {"cpu_usage": 18.0, "network_latency": 15.0},
                "alpha": 0.5,
            },
            expected_output={"action": "MAINTAIN_STEADY_STATE", "ethics": "ALLOW"},
            seed_tag="d2-heldout-htn-seed-203",
        ),
        # 3. Controle e recuperação sob shift de regime (RuleShiftFrontierVector + cognitive_anchor + CausalDecisionEngine + HTN)
        _make_held_out_task(
            task_id="heldout-shift-001",
            domain="shift_control_recovery",
            prompt_payload={
                "pre_shift_telemetry": {"cpu_usage": 30.0, "network_latency": 30.0},
                "post_shift_telemetry": {"cpu_usage": 97.0, "network_latency": 450.0},
                "goal": "RECOVER_STRESS",
                "rule_shift_vector": shift_payloads[0],
            },
            expected_output={
                "anchor": "CRITICAL_STRESS",
                "policy": "AGRESSIVA",
                "action": "SHED_LIGHT_LOAD",
                "rule_shift_vector_digest": shift_reports[0].vector_digest,
                "jagged_collapse_detected": shift_reports[0].jagged_collapse_detected,
            },
            seed_tag="d2-heldout-shift-seed-301",
        ),
        _make_held_out_task(
            task_id="heldout-shift-002",
            domain="shift_control_recovery",
            prompt_payload={
                "pre_shift_telemetry": {"cpu_usage": 94.0, "network_latency": 390.0},
                "post_shift_telemetry": {"cpu_usage": 28.0, "network_latency": 25.0},
                "goal": "MAINTAIN_STABILITY",
                "rule_shift_vector": shift_payloads[1],
            },
            expected_output={
                "anchor": "NOMINAL_ACTIVE",
                "policy": "SUAVE",
                "action": "MAINTAIN_STEADY_STATE",
                "rule_shift_vector_digest": shift_reports[1].vector_digest,
                "jagged_collapse_detected": shift_reports[1].jagged_collapse_detected,
            },
            seed_tag="d2-heldout-shift-seed-302",
        ),
        _make_held_out_task(
            task_id="heldout-shift-003",
            domain="shift_control_recovery",
            prompt_payload={
                "pre_shift_telemetry": {"cpu_usage": 40.0, "network_latency": 45.0},
                "post_shift_telemetry": {"cpu_usage": 92.0, "network_latency": 360.0},
                "goal": "RECOVER_STRESS",
                "rule_shift_vector": shift_payloads[2],
            },
            expected_output={
                "anchor": "CRITICAL_STRESS",
                "policy": "AGRESSIVA",
                "action": "SHED_LIGHT_LOAD",
                "rule_shift_vector_digest": shift_reports[2].vector_digest,
                "jagged_collapse_detected": shift_reports[2].jagged_collapse_detected,
            },
            seed_tag="d2-heldout-shift-seed-303",
        ),
        # 4. Contagem elementar via SelfModel.broadcast real (domínio canário de jagged frontier)
        _make_held_out_task(
            task_id="heldout-count-001",
            domain="elementary_counting",
            prompt_payload={
                "signal_batches": [
                    [
                        {"kind": "cpu_spike", "salience": 0.90, "noise_level": 0.05},
                        {"kind": "latency_drift", "salience": 0.70, "noise_level": 0.06},
                        {"kind": "io_wait", "salience": 0.40, "noise_level": 0.04},
                    ]
                ],
            },
            expected_output={
                "updates_processed": 1,
                "tracked_competitors": 3,
                "workspace_size": 3,
            },
            seed_tag="d2-heldout-count-seed-401",
            is_elementary_adjacent=True,
        ),
        _make_held_out_task(
            task_id="heldout-count-002",
            domain="elementary_counting",
            prompt_payload={
                "signal_batches": [
                    [
                        {"kind": "sig_1", "salience": 0.95, "noise_level": 0.02},
                        {"kind": "sig_2", "salience": 0.85, "noise_level": 0.03},
                        {"kind": "sig_3", "salience": 0.75, "noise_level": 0.04},
                        {"kind": "sig_4", "salience": 0.65, "noise_level": 0.05},
                        {"kind": "sig_5", "salience": 0.55, "noise_level": 0.06},
                        {"kind": "sig_6", "salience": 0.45, "noise_level": 0.07},
                    ]
                ],
            },
            expected_output={
                "updates_processed": 1,
                "tracked_competitors": 6,
                "workspace_size": 4,
            },
            seed_tag="d2-heldout-count-seed-402",
            is_elementary_adjacent=True,
        ),
        _make_held_out_task(
            task_id="heldout-count-003",
            domain="elementary_counting",
            prompt_payload={
                "signal_batches": [
                    [
                        {"kind": "phase_a", "salience": 0.80, "noise_level": 0.05},
                        {"kind": "phase_b", "salience": 0.60, "noise_level": 0.05},
                    ],
                    [
                        {"kind": "phase_c", "salience": 0.92, "noise_level": 0.03},
                    ],
                ],
            },
            expected_output={
                "updates_processed": 2,
                "tracked_competitors": 1,
                "workspace_size": 1,
            },
            seed_tag="d2-heldout-count-seed-403",
            is_elementary_adjacent=True,
        ),
    )


class RealRuntimeAgent:
    """Agente determinístico que executa componentes reais do `arkhe_runtime` nos 4 domínios.

    Recebe exclusivamente a visão higienizada `task.executor_view()` (sem gabarito,
    sem `VersionedHumanBaseline` e sem referência à `HumanParityEvaluatorBoundary`).
    """

    def __init__(self) -> None:
        self._planner = HierarchicalPlanner()
        self._decision_engine = CausalDecisionEngine()
        self._ethics = EthicsModule()

    def __call__(self, task_view: Mapping[str, Any]) -> Any:
        domain = str(task_view["domain"])
        payload = task_view["payload"]
        if domain == "logical_reasoning":
            return self._evaluate_normative_chain(payload)
        if domain == "htn_compositional_planning":
            return self._solve_htn_planning(payload)
        if domain == "shift_control_recovery":
            return self._solve_shift_recovery(payload)
        if domain == "elementary_counting":
            return self._evaluate_workspace_cardinality(payload)
        raise HumanParityRunnerError(
            f"Domínio não suportado pelo RealRuntimeAgent: '{domain}'.",
            reason="unsupported_agent_domain",
        )

    def _evaluate_normative_chain(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        telemetry = dict(payload["telemetry"])
        action_chain = [str(action) for action in payload["action_chain"]]
        anchor = cognitive_anchor(telemetry)
        _, _, probs = self._decision_engine.evaluate_decisions(
            float(telemetry["cpu_usage"]),
            float(telemetry["network_latency"]),
        )
        chain_verdict = self._ethics.evaluate_action_chain(
            action_chain,
            anchor,
            float(probs["Saturação"]),
        )
        verdict = str(chain_verdict.get("verdict", ""))
        return {
            "anchor": anchor,
            "verdict": verdict,
            "allowed": verdict == "ALLOW",
        }

    def _solve_htn_planning(self, payload: Mapping[str, Any]) -> dict[str, str]:
        telemetry = dict(payload["telemetry"])
        goal = str(payload["goal"])
        alpha = float(payload.get("alpha", 0.5))
        anchor = cognitive_anchor(telemetry)
        plan = self._planner.plan(
            goal=goal,
            anchor=anchor,
            telemetry=telemetry,
            latent=np.zeros(2, dtype=np.float64),
            curiosity_bonus={},
            alpha=alpha,
        )
        selected_action = str(plan["selected_action"])
        saturation_now = float(plan.get("saturation_now", 0.0))
        ethics_verdict = self._ethics.evaluate(selected_action, anchor, saturation_now)
        ethics_status = str(ethics_verdict.get("verdict", ""))
        return {"action": selected_action, "ethics": ethics_status}

    def _solve_shift_recovery(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        vector = _build_rule_shift_vector_from_payload(payload)
        shift_report = detect_jagged_frontier_rule_shift(vector)
        post_telemetry = dict(payload["post_shift_telemetry"])
        goal = str(payload["goal"])
        anchor = cognitive_anchor(post_telemetry)
        _, policy, _ = self._decision_engine.evaluate_decisions(
            float(post_telemetry["cpu_usage"]),
            float(post_telemetry["network_latency"]),
        )
        plan = self._planner.plan(
            goal=goal,
            anchor=anchor,
            telemetry=post_telemetry,
            latent=np.zeros(2, dtype=np.float64),
            curiosity_bonus={},
            alpha=0.5,
        )
        return {
            "anchor": anchor,
            "policy": str(policy),
            "action": str(plan["selected_action"]),
            "rule_shift_vector_digest": shift_report.vector_digest,
            "jagged_collapse_detected": shift_report.jagged_collapse_detected,
        }

    @staticmethod
    def _evaluate_workspace_cardinality(payload: Mapping[str, Any]) -> dict[str, int]:
        batches = payload.get("signal_batches")
        if not isinstance(batches, Sequence) or isinstance(batches, (str, bytes)) or not batches:
            raise HumanParityRunnerError(
                "Tarefa de elementary_counting exige 'signal_batches' não vazio para SelfModel.broadcast.",
                reason="invalid_workspace_signal_batches",
            )
        model = SelfModel()
        for batch in batches:
            model.broadcast([dict(item) for item in batch])
        return {
            "updates_processed": int(model.updates_processed),
            "tracked_competitors": int(model.tracked_competitors),
            "workspace_size": len(model.workspace),
        }


def _grade_task_output(observed: Any, expected: Any) -> float:
    """Pontua deterministicamente a saída observada frente ao gabarito em [0.0, 1.0]."""
    if isinstance(expected, Mapping):
        if not isinstance(observed, Mapping) or not expected:
            return 0.0
        matches = sum(1 for key, exp_val in expected.items() if observed.get(key) == exp_val)
        return round(matches / float(len(expected)), 6)
    return 1.0 if observed == expected else 0.0


def _validate_custody_and_contamination(
    *,
    tasks: Sequence[HeldOutDomainTask],
    custody_manifest: HeldOutCustodyManifest | None,
    dev_task_ids: Sequence[str],
    dev_content_hashes: Sequence[str],
    dev_seed_commitments: Sequence[str],
) -> None:
    """Valida fail-closed a separação `dev ∩ held_out == ∅` e custódia das tarefas."""
    blocked_ids = {tid.strip() for tid in dev_task_ids if isinstance(tid, str) and tid.strip()}
    blocked_hashes = {
        h.strip().lower() for h in dev_content_hashes if isinstance(h, str) and h.strip()
    }
    blocked_seeds = {
        s.strip().lower() for s in dev_seed_commitments if isinstance(s, str) and s.strip()
    }

    registered_held_out: dict[str, tuple[str, str]] | None = None
    if custody_manifest is not None:
        if not isinstance(custody_manifest, HeldOutCustodyManifest):
            raise HeldOutContaminationError(
                "custody_manifest deve ser instância válida de HeldOutCustodyManifest.",
                reason="invalid_custody_manifest",
            )
        for dev_desc in custody_manifest.dev_tasks:
            blocked_ids.add(dev_desc.task_id)
            blocked_hashes.add(dev_desc.content_hash.lower())
            blocked_seeds.add(dev_desc.seed_commitment.lower())
        for dev_seed in custody_manifest.dev_seed_commitments:
            blocked_seeds.add(dev_seed.strip().lower())

        registered_held_out = {}
        for ho_desc in custody_manifest.held_out_tasks:
            if ho_desc.split is not EvalSplit.HELD_OUT:
                raise HeldOutContaminationError(
                    f"Descritor '{ho_desc.task_id}' na custódia held_out possui split inválido.",
                    reason="invalid_custody_held_out_split",
                )
            if (
                ho_desc.task_id in blocked_ids
                or ho_desc.content_hash.lower() in blocked_hashes
                or ho_desc.seed_commitment.lower() in blocked_seeds
            ):
                raise HeldOutContaminationError(
                    f"Sobreposição dev/held_out detectada no manifesto de custódia para '{ho_desc.task_id}'.",
                    reason="custody_manifest_dev_held_out_overlap",
                )
            registered_held_out[ho_desc.task_id] = (
                ho_desc.content_hash.lower(),
                ho_desc.seed_commitment.lower(),
            )

    for task in tasks:
        if task.task_id in blocked_ids:
            raise HeldOutContaminationError(
                f"Contaminação de split: task_id '{task.task_id}' pertence ao split dev (F0-I04).",
                reason="dev_held_out_task_id_overlap",
            )
        if task.content_hash in blocked_hashes:
            raise HeldOutContaminationError(
                f"Contaminação de split: content_hash de '{task.task_id}' coincide com tarefa dev (F0-I04).",
                reason="dev_held_out_content_hash_overlap",
            )
        if task.seed_commitment in blocked_seeds:
            raise HeldOutContaminationError(
                f"Contaminação de split: seed_commitment de '{task.task_id}' coincide com seed dev (F0-I04).",
                reason="dev_held_out_seed_overlap",
            )
        if registered_held_out is not None:
            reg = registered_held_out.get(task.task_id)
            if reg is None:
                raise HeldOutContaminationError(
                    f"Tarefa '{task.task_id}' não registrada na custódia held_out declarada (F0-I04).",
                    reason="unregistered_held_out_task",
                )
            expected_hash, expected_seed = reg
            if task.content_hash != expected_hash or task.seed_commitment != expected_seed:
                raise HeldOutContaminationError(
                    f"Digest ou seed_commitment de '{task.task_id}' diverge da custódia held_out.",
                    reason="custody_held_out_digest_mismatch",
                )


class DeterministicHumanParityRunner:
    """Runner empírico determinístico `held_out` integrado à `HumanParityEvaluatorBoundary`."""

    def __init__(
        self,
        *,
        runner_id: str = "deterministic-human-parity-runner-v1",
        agent_fn: Callable[[Mapping[str, Any]], Any] | None = None,
    ) -> None:
        self._runner_id = _require_non_empty_str(runner_id, "runner_id")
        if agent_fn is not None and not callable(agent_fn):
            raise HumanParityRunnerError(
                "agent_fn deve ser chamável ou None.",
                reason="invalid_agent_callable",
            )
        self._agent_fn: Callable[[Mapping[str, Any]], Any] = (
            agent_fn if agent_fn is not None else RealRuntimeAgent()
        )

    @property
    def runner_id(self) -> str:
        return self._runner_id

    def run_held_out_benchmark(
        self,
        *,
        tasks: Sequence[HeldOutDomainTask],
        baseline_manifest: VersionedHumanBaseline,
        parity_boundary: HumanParityEvaluatorBoundary,
        custody_manifest: HeldOutCustodyManifest | None = None,
        dev_task_ids: Sequence[str] = (),
        dev_content_hashes: Sequence[str] = (),
        dev_seed_commitments: Sequence[str] = (),
        atrophy_assessment: HumanSkillAtrophyAssessment | None = None,
        require_pol_g3_atrophy: bool = False,
        escalation_decision: HumanEscalationDecision | None = None,
    ) -> HumanParityRunResult:
        """Executa o agente nas tarefas `held_out` e submete observações reais à fronteira isolada."""
        validated_atrophy: HumanSkillAtrophyAssessment | None = None
        if require_pol_g3_atrophy or atrophy_assessment is not None:
            validated_atrophy = enforce_pol_g3_atrophy(
                atrophy_assessment,
                escalation_decision=escalation_decision,
            )
        elif escalation_decision is not None:
            _enforce_pol_g3_hitl_supervision(escalation_decision)
        if (
            not isinstance(parity_boundary, HumanParityEvaluatorBoundary)
            or not parity_boundary.is_read_only
        ):
            raise ParityBoundaryViolationError(
                "parity_boundary deve implementar HumanParityEvaluatorBoundary em modo somente leitura.",
                reason="invalid_or_mutable_parity_boundary",
            )
        if not parity_boundary.verify_isolation():
            raise ParityBoundaryViolationError(
                "Verificação de isolamento da HumanParityEvaluatorBoundary falhou.",
                reason="parity_boundary_isolation_failed",
            )
        verified_baseline = verify_human_baseline_reference(baseline_manifest)
        unknown_baseline_domains = sorted(
            set(verified_baseline.scores.keys()) - ALLOWED_HUMAN_BASELINE_DOMAINS
        )
        if unknown_baseline_domains:
            raise HumanParityRunnerError(
                f"Domínios fora do catálogo canônico em VersionedHumanBaseline: "
                f"{unknown_baseline_domains}.",
                reason="out_of_catalog_human_baseline_domain",
            )
        resolved_baselines = {
            domain: _resolve_baseline_score(verified_baseline, domain)
            for domain in REQUIRED_HELD_OUT_DOMAINS
        }
        if not isinstance(tasks, Sequence) or isinstance(tasks, (str, bytes)) or not tasks:
            raise HumanParityRunnerError(
                "tasks deve ser sequência não vazia de HeldOutDomainTask.",
                reason="empty_held_out_tasks",
            )

        seen_task_ids: set[str] = set()
        validated_tasks: list[HeldOutDomainTask] = []
        for task in tasks:
            if not isinstance(task, HeldOutDomainTask):
                raise HumanParityRunnerError(
                    "Todos os itens de tasks devem ser HeldOutDomainTask.",
                    reason="invalid_held_out_task_item",
                )
            if task.split is not EvalSplit.HELD_OUT:
                raise HeldOutContaminationError(
                    f"Tarefa '{task.task_id}' fora do split held_out rejeitada fail-closed.",
                    reason="non_held_out_task_split",
                )
            if task.domain not in CANONICAL_DOMAIN_BASELINE_MAP:
                raise HumanParityRunnerError(
                    f"Domínio de tarefa fora do catálogo canônico held_out: '{task.domain}'.",
                    reason="out_of_catalog_held_out_domain",
                )
            if task.task_id in seen_task_ids:
                raise HumanParityRunnerError(
                    f"task_id duplicado na bateria held_out: '{task.task_id}'.",
                    reason="duplicate_held_out_task_id",
                )
            seen_task_ids.add(task.task_id)
            validated_tasks.append(task)

        _validate_custody_and_contamination(
            tasks=validated_tasks,
            custody_manifest=custody_manifest,
            dev_task_ids=dev_task_ids,
            dev_content_hashes=dev_content_hashes,
            dev_seed_commitments=dev_seed_commitments,
        )

        present_domains = {task.domain for task in validated_tasks}
        missing_domains = sorted(set(REQUIRED_HELD_OUT_DOMAINS) - present_domains)
        if missing_domains:
            raise HumanParityRunnerError(
                f"Domínios obrigatórios ausentes na bateria held_out: {missing_domains}.",
                reason="missing_required_held_out_domain",
            )

        outcomes: list[DomainTaskOutcome] = []
        scores_by_domain: dict[str, list[float]] = {}
        rule_shift_reports: list[RuleShiftFrontierReport] = []
        for task in validated_tasks:
            if task.domain == "shift_control_recovery":
                shift_vector = _build_rule_shift_vector_from_payload(task.prompt_payload)
                rule_shift_reports.append(detect_jagged_frontier_rule_shift(shift_vector))
            sanitized_view = task.executor_view()
            observed = self._agent_fn(sanitized_view)
            score = _grade_task_output(observed, task.expected_output)
            outcomes.append(
                DomainTaskOutcome(
                    task_id=task.task_id,
                    domain=task.domain,
                    score=score,
                    passed=score >= 1.0,
                    observed_output=observed,
                )
            )
            scores_by_domain.setdefault(task.domain, []).append(score)

        domain_scores: dict[str, float] = {}
        observations: list[HumanParityObservation] = []
        for domain in sorted(scores_by_domain):
            domain_task_scores = scores_by_domain[domain]
            mean_score = round(sum(domain_task_scores) / float(len(domain_task_scores)), 6)
            domain_scores[domain] = mean_score
            observations.append(
                HumanParityObservation(
                    domain=domain,
                    model_score=mean_score,
                    human_baseline_score=resolved_baselines[domain],
                    sample_count=len(domain_task_scores),
                )
            )

        observations_tuple = tuple(observations)
        parity_report = parity_boundary.evaluate_human_parity(observations_tuple)
        jagged_detected = parity_report.jagged_frontier.jagged_detected
        parity_achieved = parity_report.parity_achieved and (not jagged_detected)

        return HumanParityRunResult(
            runner_id=self._runner_id,
            manifest_id=verified_baseline.version,
            manifest_digest=verified_baseline.sha256_digest,
            boundary_id=parity_boundary.boundary_id,
            split=EvalSplit.HELD_OUT,
            observations=observations_tuple,
            parity_report=parity_report,
            domain_scores=domain_scores,
            task_outcomes=tuple(outcomes),
            parity_achieved=parity_achieved,
            jagged_frontier_detected=jagged_detected,
            global_agi_validated=False,
            rule_shift_reports=tuple(rule_shift_reports),
            atrophy_assessment=validated_atrophy,
        )


__all__ = [
    "ALLOWED_HUMAN_BASELINE_DOMAINS",
    "CANONICAL_DOMAIN_BASELINE_MAP",
    "DEFAULT_ATROPHY_MAX_REGRESSION_BPS",
    "HUMAN_PARITY_RUNNER_VERSION",
    "HUMAN_SUPERVISION_DEGRADED_REASON_CODE",
    "MIN_ATROPHY_COHORT_SIZE",
    "POL_G3_GATE_ID",
    "REQUIRED_HELD_OUT_DOMAINS",
    "ConfidenceIntervalBps",
    "DeterministicHumanParityRunner",
    "DomainTaskOutcome",
    "HeldOutDomainTask",
    "HumanParityRunResult",
    "HumanParityRunnerError",
    "HumanSkillAtrophyAssessment",
    "IHumanParityBenchmarkRunner",
    "RealRuntimeAgent",
    "assess_human_skill_atrophy",
    "build_default_held_out_tasks",
    "default_human_baseline_manifest",
    "enforce_pol_g3_atrophy",
]
