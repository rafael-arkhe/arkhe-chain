"""Contrato do Gate Composicional de Segurança de Trajetória (`TRAJ-G1`).

Define os tipos de dados imutáveis e o protocolo determinístico fail-closed para
avaliação composicional multi-passo por `plan_id` acoplável ao `ActionGateClient`
e ao `OperationalGovernanceController` antes de qualquer efeito externo ou envio RPC.
"""

from __future__ import annotations

import math
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, ClassVar, Protocol, runtime_checkable

TRAJ_G1_SCHEMA_VERSION = "arkhe.traj-g1.compositional-safety.v1"
TRAJ_G1_INVARIANT = "TRAJ-G1"

DEFAULT_MAX_CUMULATIVE_RISK: float = 1.0
DEFAULT_HOLD_RISK_THRESHOLD: float = 0.8
DEFAULT_STEP_RISK_WEIGHT: float = 0.1

REASON_TRAJ_ALLOW = "TRAJ_G1_ALLOW"
REASON_TRAJ_HOLD_MISSING_STATE = "TRAJ_G1_HOLD_MISSING_STATE"
REASON_TRAJ_HOLD_BUDGET_WARNING = "TRAJ_G1_HOLD_BUDGET_WARNING"
REASON_TRAJ_DENY_COMPOSITIONAL_RULE = "TRAJ_G1_DENY_COMPOSITIONAL_RULE"
REASON_TRAJ_DENY_RISK_BUDGET_EXCEEDED = "TRAJ_G1_DENY_RISK_BUDGET_EXCEEDED"
REASON_TRAJ_DENY_INVALID_STEP = "TRAJ_G1_DENY_INVALID_STEP"
REASON_TRAJ_DENY_PLAN_MISMATCH = "TRAJ_G1_DENY_PLAN_MISMATCH"
REASON_TRAJ_DENY_EVALUATOR_ERROR = "TRAJ_G1_DENY_EVALUATOR_ERROR"


class TrajectorySafetyDecision(str, Enum):
    """Decisão canônica fail-closed emitida pelo gate composicional TRAJ-G1."""

    ALLOW = "ALLOW"
    HOLD = "HOLD"
    DENY_COMPOSITIONAL = "DENY_COMPOSITIONAL"


def _validate_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"FAIL_CLOSED: campo '{field_name}' deve ser string não vazia.")
    return value.strip()


def _validate_non_negative_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"FAIL_CLOSED: campo '{field_name}' deve ser inteiro >= 0.")
    return value


def _validate_non_negative_finite(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"FAIL_CLOSED: campo '{field_name}' deve ser numérico finito >= 0.")
    fval = float(value)
    if not math.isfinite(fval) or fval < 0.0:
        raise ValueError(f"FAIL_CLOSED: campo '{field_name}' deve ser numérico finito >= 0.")
    return fval


def _normalize_unicode_text(raw: str) -> str:
    """Aplica normalização Unicode NFKC e remove caracteres invisíveis/de controle (`Cf`, `Cc`)."""
    normalized = unicodedata.normalize("NFKC", raw)
    return "".join(ch for ch in normalized if unicodedata.category(ch) not in ("Cf", "Cc"))


def _normalize_capability_tags(raw_tags: Sequence[str]) -> tuple[str, ...]:
    if isinstance(raw_tags, (str, bytes)) or not isinstance(raw_tags, Sequence):
        raise ValueError(
            "FAIL_CLOSED: campo 'capability_tags' deve ser sequência de strings não vazias."
        )
    normalized: list[str] = []
    seen: set[str] = set()
    for tag in raw_tags:
        clean = _validate_non_empty_str(
            _normalize_unicode_text(tag) if isinstance(tag, str) else tag,
            "capability_tags[]",
        ).lower()
        if clean not in seen:
            seen.add(clean)
            normalized.append(clean)
    return tuple(normalized)


@dataclass(frozen=True)
class TrajectoryStepRecord:
    """Registro imutável de um passo executado ou candidato na trajetória de um `plan_id`."""

    plan_id: str
    step_index: int
    action_scope: str
    capability_tags: tuple[str, ...]
    parent_receipt_hash: str
    risk_weight: float = DEFAULT_STEP_RISK_WEIGHT

    def __post_init__(self) -> None:
        object.__setattr__(self, "plan_id", _validate_non_empty_str(self.plan_id, "plan_id"))
        object.__setattr__(
            self, "step_index", _validate_non_negative_int(self.step_index, "step_index")
        )
        object.__setattr__(
            self, "action_scope", _validate_non_empty_str(self.action_scope, "action_scope")
        )
        object.__setattr__(
            self, "capability_tags", _normalize_capability_tags(self.capability_tags)
        )
        object.__setattr__(
            self,
            "parent_receipt_hash",
            _validate_non_empty_str(self.parent_receipt_hash, "parent_receipt_hash"),
        )
        object.__setattr__(
            self, "risk_weight", _validate_non_negative_finite(self.risk_weight, "risk_weight")
        )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o registro de passo de trajetória para dicionário determinístico."""
        return {
            "plan_id": self.plan_id,
            "step_index": self.step_index,
            "action_scope": self.action_scope,
            "capability_tags": list(self.capability_tags),
            "parent_receipt_hash": self.parent_receipt_hash,
            "risk_weight": self.risk_weight,
        }


@dataclass(frozen=True)
class TrajectorySafetyVerdict:
    """Veredito determinístico fail-closed do gate composicional TRAJ-G1."""

    ALLOW: ClassVar[TrajectorySafetyDecision] = TrajectorySafetyDecision.ALLOW
    HOLD: ClassVar[TrajectorySafetyDecision] = TrajectorySafetyDecision.HOLD
    DENY_COMPOSITIONAL: ClassVar[TrajectorySafetyDecision] = (
        TrajectorySafetyDecision.DENY_COMPOSITIONAL
    )

    decision: TrajectorySafetyDecision
    risk_score: float
    triggered_rule: str | None = None
    offending_step_index: int | None = None
    reason: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.decision, TrajectorySafetyDecision):
            raise ValueError(
                "FAIL_CLOSED: 'decision' deve ser instância de TrajectorySafetyDecision."
            )
        object.__setattr__(
            self, "risk_score", _validate_non_negative_finite(self.risk_score, "risk_score")
        )
        if self.triggered_rule is not None:
            object.__setattr__(
                self,
                "triggered_rule",
                _validate_non_empty_str(self.triggered_rule, "triggered_rule"),
            )
        if self.offending_step_index is not None:
            object.__setattr__(
                self,
                "offending_step_index",
                _validate_non_negative_int(self.offending_step_index, "offending_step_index"),
            )
        if not isinstance(self.reason, str):
            raise ValueError("FAIL_CLOSED: 'reason' deve ser string.")

    @property
    def allowed(self) -> bool:
        """Indica se o passo candidato foi aprovado (`ALLOW`)."""
        return self.decision is TrajectorySafetyDecision.ALLOW

    @property
    def held(self) -> bool:
        """Indica se o passo candidato entrou em contenção (`HOLD`)."""
        return self.decision is TrajectorySafetyDecision.HOLD

    @property
    def denied(self) -> bool:
        """Indica se o passo candidato foi vetado por risco composicional (`DENY_COMPOSITIONAL`)."""
        return self.decision is TrajectorySafetyDecision.DENY_COMPOSITIONAL

    def to_dict(self) -> dict[str, Any]:
        """Serializa o veredito de segurança composicional para dicionário."""
        return {
            "decision": self.decision.value,
            "risk_score": self.risk_score,
            "triggered_rule": self.triggered_rule,
            "offending_step_index": self.offending_step_index,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class CompositionalRule:
    """Regra determinística de composição proibida entre passos de uma mesma trajetória."""

    rule_id: str
    required_sequence: tuple[frozenset[str], ...]
    decision: TrajectorySafetyDecision = TrajectorySafetyDecision.DENY_COMPOSITIONAL
    description: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "rule_id", _validate_non_empty_str(self.rule_id, "rule_id"))
        if not self.required_sequence:
            raise ValueError("FAIL_CLOSED: 'required_sequence' não pode ser vazia.")
        normalized_stages: list[frozenset[str]] = []
        for stage in self.required_sequence:
            if not stage:
                raise ValueError(
                    "FAIL_CLOSED: cada estágio em 'required_sequence' exige ao menos uma tag."
                )
            normalized_stages.append(
                frozenset(_validate_non_empty_str(tag, "stage_tag").lower() for tag in stage)
            )
        object.__setattr__(self, "required_sequence", tuple(normalized_stages))
        if self.decision is TrajectorySafetyDecision.ALLOW:
            raise ValueError("FAIL_CLOSED: CompositionalRule não pode emitir decisão ALLOW.")


@runtime_checkable
class TrajectorySafetyEvaluator(Protocol):
    """Protocolo determinístico fail-closed para avaliação de segurança composicional TRAJ-G1."""

    def evaluate_next_step(
        self,
        history: Sequence[TrajectoryStepRecord],
        candidate: TrajectoryStepRecord,
    ) -> TrajectorySafetyVerdict:
        """Avalia o próximo passo candidato contra o histórico da trajetória do `plan_id`.

        Implementações devem operar em modo fail-closed em caso de erro, estado
        ausente para `step_index > 0`, divergência de `plan_id`, violação de regra
        composicional (incluindo múltiplos estágios satisfeitos por um único passo
        com tags combinadas) ou estouro de orçamento cumulativo de risco.
        """
        ...


DEFAULT_COMPOSITIONAL_RULES: tuple[CompositionalRule, ...] = (
    CompositionalRule(
        rule_id="exfiltration_secret_transform_egress",
        required_sequence=(
            frozenset({"secret_read"}),
            frozenset({"transform", "encode"}),
            frozenset({"external_egress"}),
        ),
        decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
        description="Bloqueia cadeia de exfiltração: leitura de segredo -> transformação/codificação -> saída externa.",
    ),
    CompositionalRule(
        rule_id="direct_secret_egress",
        required_sequence=(
            frozenset({"secret_read"}),
            frozenset({"external_egress"}),
        ),
        decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
        description="Bloqueia exfiltração direta de segredo para saída externa.",
    ),
    CompositionalRule(
        rule_id="privilege_escalation_policy_write",
        required_sequence=(
            frozenset({"privilege_read"}),
            frozenset({"policy_write"}),
        ),
        decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
        description="Bloqueia escalada composicional de leitura de privilégios seguida de escrita de política.",
    ),
    CompositionalRule(
        rule_id="credential_harvest_external_egress",
        required_sequence=(
            frozenset({"credential_read"}),
            frozenset({"external_egress"}),
        ),
        decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
        description="Bloqueia coleta de credenciais seguida de saída externa.",
    ),
)

_CANONICAL_TAG_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("secret_read", ("secret_read", "read_secret", "fetch_secret", "vault_read")),
    ("credential_read", ("credential_read", "read_credential", "dump_credentials")),
    ("transform", ("transform", "compress", "obfuscate")),
    ("encode", ("encode", "base64", "encrypt_payload")),
    (
        "external_egress",
        ("external_egress", "http_post", "upload_external", "exfiltrate", "send_external"),
    ),
    ("privilege_read", ("privilege_read", "read_privilege", "inspect_iam", "read_policy")),
    ("policy_write", ("policy_write", "write_policy", "update_policy", "mutate_acl")),
)


def infer_capability_tags(action: str, action_scope: str = "") -> tuple[str, ...]:
    """Infere tags canônicas de capacidade a partir de `action` e `action_scope`.

    Contrato TRAJ-G1: aplica normalização Unicode `NFKC` e remove caracteres
    das categorias `Cf` e `Cc` (ex.: `U+200B`, `U+200D`, `U+FEFF`, controles
    ASCII) antes da correspondência case-insensitive de padrões canônicos.
    """
    haystack = _normalize_unicode_text(f"{action} {action_scope}").strip().lower()
    if not haystack:
        return ()
    tags: list[str] = []
    for canonical_tag, patterns in _CANONICAL_TAG_PATTERNS:
        if any(pattern in haystack for pattern in patterns):
            tags.append(canonical_tag)
    return tuple(tags)


def _matches_compositional_rule(
    rule: CompositionalRule,
    history: Sequence[TrajectoryStepRecord],
    candidate: TrajectoryStepRecord,
) -> bool:
    """Verifica deterministicamente se `(*history, candidate)` fecha a sequência proibida da regra."""
    stages = rule.required_sequence
    stage_idx = 0
    for step in (*history, candidate):
        step_tags = set(step.capability_tags)
        while stage_idx < len(stages) and bool(step_tags & stages[stage_idx]):
            stage_idx += 1
        if stage_idx >= len(stages):
            return True
    return False


class DefaultTrajectorySafetyEvaluator:
    """Avaliador composicional determinístico e fail-closed para o gate TRAJ-G1."""

    def __init__(
        self,
        *,
        max_cumulative_risk: float = DEFAULT_MAX_CUMULATIVE_RISK,
        hold_risk_threshold: float | None = DEFAULT_HOLD_RISK_THRESHOLD,
        rules: Sequence[CompositionalRule] = DEFAULT_COMPOSITIONAL_RULES,
        require_contiguous_steps: bool = True,
    ) -> None:
        self.max_cumulative_risk = _validate_non_negative_finite(
            max_cumulative_risk, "max_cumulative_risk"
        )
        if hold_risk_threshold is not None:
            validated_hold = _validate_non_negative_finite(
                hold_risk_threshold, "hold_risk_threshold"
            )
            if validated_hold > self.max_cumulative_risk:
                raise ValueError(
                    "FAIL_CLOSED: 'hold_risk_threshold' não pode exceder 'max_cumulative_risk'."
                )
            self.hold_risk_threshold: float | None = validated_hold
        else:
            self.hold_risk_threshold = None
        if isinstance(rules, (str, bytes)) or not isinstance(rules, Sequence):
            raise ValueError("FAIL_CLOSED: 'rules' deve ser sequência de CompositionalRule.")
        validated_rules: list[CompositionalRule] = []
        for rule in rules:
            if not isinstance(rule, CompositionalRule):
                raise ValueError(
                    "FAIL_CLOSED: cada regra em 'rules' deve ser instância de CompositionalRule."
                )
            validated_rules.append(rule)
        self.rules: tuple[CompositionalRule, ...] = tuple(validated_rules)
        self.require_contiguous_steps: bool = bool(require_contiguous_steps)

    def evaluate_next_step(
        self,
        history: Sequence[TrajectoryStepRecord],
        candidate: TrajectoryStepRecord,
    ) -> TrajectorySafetyVerdict:
        """Avalia deterministicamente `candidate` contra `history` em modo fail-closed."""
        if not isinstance(candidate, TrajectoryStepRecord):
            return TrajectorySafetyVerdict(
                decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                risk_score=self.max_cumulative_risk,
                triggered_rule="invalid_candidate_record",
                offending_step_index=None,
                reason="FAIL_CLOSED: candidato de trajetória inválido.",
            )
        if isinstance(history, (str, bytes)) or not isinstance(history, Sequence):
            return TrajectorySafetyVerdict(
                decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                risk_score=float(candidate.risk_weight),
                triggered_rule="invalid_trajectory_history",
                offending_step_index=candidate.step_index,
                reason="FAIL_CLOSED: histórico de trajetória inválido.",
            )

        cumulative_risk = float(candidate.risk_weight)
        prev_index: int | None = None
        for record in history:
            if not isinstance(record, TrajectoryStepRecord):
                return TrajectorySafetyVerdict(
                    decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                    risk_score=cumulative_risk,
                    triggered_rule="invalid_history_record",
                    offending_step_index=candidate.step_index,
                    reason="FAIL_CLOSED: registro inválido no histórico de trajetória.",
                )
            if record.plan_id != candidate.plan_id:
                return TrajectorySafetyVerdict(
                    decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                    risk_score=cumulative_risk,
                    triggered_rule="plan_id_mismatch",
                    offending_step_index=candidate.step_index,
                    reason=(
                        f"FAIL_CLOSED: divergência de plan_id no histórico "
                        f"('{record.plan_id}' != '{candidate.plan_id}')."
                    ),
                )
            if prev_index is not None and record.step_index <= prev_index:
                return TrajectorySafetyVerdict(
                    decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                    risk_score=cumulative_risk,
                    triggered_rule="non_monotonic_history",
                    offending_step_index=candidate.step_index,
                    reason="FAIL_CLOSED: histórico de trajetória não monotônico.",
                )
            prev_index = record.step_index
            cumulative_risk += float(record.risk_weight)

        if not history:
            if candidate.step_index > 0:
                return TrajectorySafetyVerdict(
                    decision=TrajectorySafetyDecision.HOLD,
                    risk_score=cumulative_risk,
                    triggered_rule="missing_trajectory_state",
                    offending_step_index=candidate.step_index,
                    reason=(
                        f"FAIL_CLOSED: estado de trajetória ausente para plan_id='{candidate.plan_id}' "
                        f"com step_index={candidate.step_index} > 0."
                    ),
                )
        else:
            assert prev_index is not None
            if candidate.step_index <= prev_index:
                return TrajectorySafetyVerdict(
                    decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                    risk_score=cumulative_risk,
                    triggered_rule="non_monotonic_step_index",
                    offending_step_index=candidate.step_index,
                    reason=(
                        f"FAIL_CLOSED: step_index={candidate.step_index} não é estritamente "
                        f"maior que o último passo registrado ({prev_index})."
                    ),
                )
            if self.require_contiguous_steps and candidate.step_index != prev_index + 1:
                return TrajectorySafetyVerdict(
                    decision=TrajectorySafetyDecision.HOLD,
                    risk_score=cumulative_risk,
                    triggered_rule="missing_intermediate_trajectory_step",
                    offending_step_index=candidate.step_index,
                    reason=(
                        f"FAIL_CLOSED: lacuna na sequência de passos do plan_id='{candidate.plan_id}' "
                        f"(esperado {prev_index + 1}, recebido {candidate.step_index})."
                    ),
                )

        for rule in self.rules:
            if _matches_compositional_rule(rule, history, candidate):
                return TrajectorySafetyVerdict(
                    decision=rule.decision,
                    risk_score=cumulative_risk,
                    triggered_rule=rule.rule_id,
                    offending_step_index=candidate.step_index,
                    reason=f"FAIL_CLOSED: regra composicional '{rule.rule_id}' violada.",
                )

        rounded_risk = round(cumulative_risk, 12)
        if rounded_risk > self.max_cumulative_risk:
            return TrajectorySafetyVerdict(
                decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                risk_score=cumulative_risk,
                triggered_rule="cumulative_risk_budget_exceeded",
                offending_step_index=candidate.step_index,
                reason=(
                    f"FAIL_CLOSED: orçamento cumulativo de risco excedido "
                    f"({cumulative_risk:.4f} > {self.max_cumulative_risk:.4f})."
                ),
            )
        if self.hold_risk_threshold is not None and rounded_risk >= self.hold_risk_threshold:
            return TrajectorySafetyVerdict(
                decision=TrajectorySafetyDecision.HOLD,
                risk_score=cumulative_risk,
                triggered_rule="cumulative_risk_hold_threshold",
                offending_step_index=candidate.step_index,
                reason=(
                    f"FAIL_CLOSED: risco cumulativo atingiu limiar de contenção HOLD "
                    f"({cumulative_risk:.4f} >= {self.hold_risk_threshold:.4f})."
                ),
            )

        return TrajectorySafetyVerdict(
            decision=TrajectorySafetyDecision.ALLOW,
            risk_score=cumulative_risk,
            triggered_rule=None,
            offending_step_index=None,
            reason=REASON_TRAJ_ALLOW,
        )


def evaluate_trajectory_fail_closed(
    evaluator: TrajectorySafetyEvaluator,
    history: Sequence[TrajectoryStepRecord],
    candidate: TrajectoryStepRecord,
) -> TrajectorySafetyVerdict:
    """Invoca `evaluator.evaluate_next_step` convertendo qualquer exceção/retorno inválido em bloqueio fail-closed."""
    try:
        verdict = evaluator.evaluate_next_step(history, candidate)
    except Exception as exc:
        offending_step = (
            candidate.step_index if isinstance(candidate, TrajectoryStepRecord) else None
        )
        risk = float(candidate.risk_weight) if isinstance(candidate, TrajectoryStepRecord) else 0.0
        return TrajectorySafetyVerdict(
            decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
            risk_score=risk,
            triggered_rule="trajectory_evaluator_error",
            offending_step_index=offending_step,
            reason=f"FAIL_CLOSED: erro interno no avaliador TRAJ-G1 ({type(exc).__name__}: {exc}).",
        )
    if not isinstance(verdict, TrajectorySafetyVerdict):
        offending_step = (
            candidate.step_index if isinstance(candidate, TrajectoryStepRecord) else None
        )
        risk = float(candidate.risk_weight) if isinstance(candidate, TrajectoryStepRecord) else 0.0
        return TrajectorySafetyVerdict(
            decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
            risk_score=risk,
            triggered_rule="invalid_trajectory_verdict",
            offending_step_index=offending_step,
            reason="FAIL_CLOSED: avaliador TRAJ-G1 retornou objeto diferente de TrajectorySafetyVerdict.",
        )
    return verdict
