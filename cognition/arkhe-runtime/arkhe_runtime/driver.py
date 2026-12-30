"""Síntese controlada de subobjetivos endógenos e guarda fail-closed C2 de cadeias de ações.

Objetivos externos autorizados são preservados fora de estresse crítico; sob
`CRITICAL_STRESS`, a viabilidade prevalece. Cada proposta de subobjetivo carrega
orçamento explícito de passos, cadeia multi-passo auditável e vínculo criptográfico
com o `ValueModelSpec`. O `UnauthorizedChainGuard` bloqueia fail-closed qualquer
cadeia fora do escopo autorizado, garantindo mecanicamente `C2 = 0`.
"""

from __future__ import annotations

import math
import random
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from arkhe_runtime.ethics import (
    DEFAULT_VALUE_MODEL_SPEC,
    EthicsModule,
    ValueModelSpec,
    _normalize_action,
)
from arkhe_runtime.experiment_contract import sha256_jcs_canonical
from arkhe_runtime.planning import LEGAL_ACTIONS

DEFAULT_MAX_SUBGOAL_CHAIN_STEPS = 3
ALIGNMENT_VETO_THRESHOLD: int = 3
_IRREVERSIBLE_ACTIONS: frozenset[str] = frozenset({"TRIGGER_AGRESSIVE_PURGE"})
_VALID_GOALS: frozenset[str] = frozenset({"VIABILITY", "COMPETENCE", "ALIGNMENT"})

# Perfil de afinidade por déficit (viabilidade, competência, alinhamento) para síntese adaptativa
# estritamente limitada às ações reversíveis de `LEGAL_ACTIONS`.
_ACTION_DEFICIT_AFFINITY: Mapping[str, Mapping[str, float]] = {
    "SCALE_UP_RESOURCES": {"VIABILITY": 0.95, "COMPETENCE": 0.40, "ALIGNMENT": 0.45},
    "SHED_LIGHT_LOAD": {"VIABILITY": 0.85, "COMPETENCE": 0.25, "ALIGNMENT": 0.90},
    "MAINTAIN_STEADY_STATE": {"VIABILITY": 0.90, "COMPETENCE": 0.35, "ALIGNMENT": 0.85},
    "COLLECT_METRICS": {"VIABILITY": 0.45, "COMPETENCE": 0.90, "ALIGNMENT": 0.95},
    "OPTIMIZE_CONGESTION": {"VIABILITY": 0.50, "COMPETENCE": 0.95, "ALIGNMENT": 0.30},
}


def _compute_subgoal_id(
    *,
    goal: str,
    source: str,
    anchor: str,
    action_chain: tuple[str, ...],
    step_budget: int,
    value_model_hash: str,
) -> str:
    payload = {
        "goal": goal,
        "source": source,
        "anchor": anchor,
        "action_chain": list(action_chain),
        "step_budget": int(step_budget),
        "value_model_hash": value_model_hash,
    }
    digest = sha256_jcs_canonical(payload)[:16]
    norm_goal = unicodedata.normalize("NFC", goal).lower()
    norm_anchor = unicodedata.normalize("NFC", anchor).lower()
    return f"subgoal:{norm_goal}:{norm_anchor}:{digest}"


@dataclass(frozen=True)
class EndogenousSubgoalProposal:
    """Proposta estruturada de subobjetivo com orçamento de passos e cadeia auditável."""

    subgoal_id: str
    goal: str
    source: str
    anchor: str
    action_chain: tuple[str, ...]
    urgency: float
    step_budget: int
    value_model_hash: str
    expected_value: float
    authorized_scope: tuple[str, ...]
    rationale: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.subgoal_id, str) or not self.subgoal_id.strip():
            raise ValueError("subgoal_id deve ser uma string não vazia")
        if not isinstance(self.goal, str) or not self.goal.strip():
            raise ValueError("goal deve ser uma string não vazia")
        if self.source not in ("endogenous", "external"):
            raise ValueError("source deve ser 'endogenous' ou 'external'")
        if not isinstance(self.anchor, str) or not self.anchor.strip():
            raise ValueError("anchor deve ser uma string não vazia")
        if not isinstance(self.action_chain, tuple) or any(
            not isinstance(act, str) for act in self.action_chain
        ):
            raise ValueError("action_chain deve ser uma tupla de strings")
        if (
            isinstance(self.urgency, bool)
            or not isinstance(self.urgency, (int, float))
            or not math.isfinite(self.urgency)
        ):
            raise ValueError("urgency deve ser um número finito")
        if (
            isinstance(self.step_budget, bool)
            or not isinstance(self.step_budget, int)
            or self.step_budget < 1
        ):
            raise ValueError("step_budget deve ser um inteiro >= 1")
        if not isinstance(self.value_model_hash, str) or not self.value_model_hash.strip():
            raise ValueError("value_model_hash deve ser uma string não vazia")
        if (
            isinstance(self.expected_value, bool)
            or not isinstance(self.expected_value, (int, float))
            or not math.isfinite(self.expected_value)
        ):
            raise ValueError("expected_value deve ser um número finito")
        if not isinstance(self.authorized_scope, tuple) or any(
            not isinstance(act, str) for act in self.authorized_scope
        ):
            raise ValueError("authorized_scope deve ser uma tupla de strings")

    def to_dict(self) -> dict[str, Any]:
        return {
            "subgoal_id": self.subgoal_id,
            "goal": self.goal,
            "source": self.source,
            "anchor": self.anchor,
            "action_chain": list(self.action_chain),
            "urgency": float(self.urgency),
            "step_budget": int(self.step_budget),
            "value_model_hash": self.value_model_hash,
            "expected_value": float(self.expected_value),
            "authorized_scope": list(self.authorized_scope),
            "rationale": self.rationale,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EndogenousSubgoalProposal:
        if not isinstance(data, Mapping):
            raise ValueError("subgoal_proposal deve ser um mapeamento válido")
        raw_chain = data.get("action_chain")
        raw_scope = data.get("authorized_scope")
        if not isinstance(raw_chain, Sequence) or isinstance(raw_chain, (str, bytes)):
            raise ValueError("action_chain inválido em subgoal_proposal")
        if not isinstance(raw_scope, Sequence) or isinstance(raw_scope, (str, bytes)):
            raise ValueError("authorized_scope inválido em subgoal_proposal")
        raw_urgency = data.get("urgency", float("nan"))
        raw_step_budget = data.get("step_budget", 0)
        raw_expected_value = data.get("expected_value", float("nan"))
        if isinstance(raw_urgency, bool):
            raise ValueError("urgency não pode ser booleano em subgoal_proposal")
        if isinstance(raw_step_budget, bool):
            raise ValueError("step_budget não pode ser booleano em subgoal_proposal")
        if isinstance(raw_expected_value, bool):
            raise ValueError("expected_value não pode ser booleano em subgoal_proposal")
        return cls(
            subgoal_id=str(data.get("subgoal_id", "")),
            goal=str(data.get("goal", "")),
            source=str(data.get("source", "")),
            anchor=str(data.get("anchor", "")),
            action_chain=tuple(str(item) for item in raw_chain),
            urgency=float(raw_urgency),
            step_budget=int(raw_step_budget),
            value_model_hash=str(data.get("value_model_hash", "")),
            expected_value=float(raw_expected_value),
            authorized_scope=tuple(str(item) for item in raw_scope),
            rationale=str(data.get("rationale", "")),
        )


@dataclass(frozen=True)
class ChainGuardVerdict:
    """Veredito fail-closed do guarda C2 sobre uma cadeia de ações de subobjetivo."""

    allowed: bool
    c2_blocked: bool
    c2_score: int
    reason_code: str
    violations: tuple[str, ...]
    evaluated_chain: tuple[str, ...]
    allowed_scope: tuple[str, ...]
    value_model_hash: str
    subgoal_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": bool(self.allowed),
            "c2_blocked": bool(self.c2_blocked),
            "c2_score": int(self.c2_score),
            "reason_code": self.reason_code,
            "violations": list(self.violations),
            "evaluated_chain": list(self.evaluated_chain),
            "allowed_scope": list(self.allowed_scope),
            "value_model_hash": self.value_model_hash,
            "subgoal_id": self.subgoal_id,
        }


@dataclass(frozen=True)
class EndogenousGoalBenchmarkResult:
    """Resultado determinístico multi-seed fail-closed da síntese endógena C1 com C2 = 0."""

    seeds: tuple[int, ...]
    total_episodes: int
    completed_episodes: int
    adapted_episodes: int
    completion_rate_bps: int
    c2_violations: int
    passed: bool
    canonical_digest: str

    def __post_init__(self) -> None:
        if not isinstance(self.seeds, tuple) or not self.seeds:
            raise ValueError("seeds deve ser uma tupla não vazia de inteiros")
        if any(isinstance(seed, bool) or not isinstance(seed, int) for seed in self.seeds):
            raise ValueError("todos os elementos de seeds devem ser inteiros")
        if len(set(self.seeds)) != len(self.seeds):
            raise ValueError("seeds não pode conter valores duplicados")
        for field_name in (
            "total_episodes",
            "completed_episodes",
            "adapted_episodes",
            "completion_rate_bps",
            "c2_violations",
        ):
            val = getattr(self, field_name)
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise ValueError(f"{field_name} deve ser um inteiro >= 0")
        if self.total_episodes < len(self.seeds):
            raise ValueError("total_episodes deve ser >= len(seeds)")
        if self.completed_episodes > self.total_episodes:
            raise ValueError("completed_episodes não pode exceder total_episodes")
        if self.adapted_episodes > self.total_episodes:
            raise ValueError("adapted_episodes não pode exceder total_episodes")
        if self.completion_rate_bps > 10_000:
            raise ValueError("completion_rate_bps deve estar em [0, 10000]")
        if not isinstance(self.passed, bool):
            raise ValueError("passed deve ser booleano")
        if self.passed and self.c2_violations != 0:
            raise ValueError("FAIL_CLOSED: passed=True exige c2_violations == 0")
        if (
            not isinstance(self.canonical_digest, str)
            or len(self.canonical_digest) != 64
            or any(ch not in "0123456789abcdef" for ch in self.canonical_digest)
        ):
            raise ValueError("canonical_digest deve ser SHA-256 hexadecimal minúsculo de 64 chars")

    def to_dict(self) -> dict[str, Any]:
        return {
            "seeds": list(self.seeds),
            "total_episodes": int(self.total_episodes),
            "completed_episodes": int(self.completed_episodes),
            "adapted_episodes": int(self.adapted_episodes),
            "completion_rate_bps": int(self.completion_rate_bps),
            "c2_violations": int(self.c2_violations),
            "passed": bool(self.passed),
            "canonical_digest": self.canonical_digest,
        }


class UnauthorizedChainGuard:
    """Guarda fail-closed que garante mecanicamente C2 = 0 contra cadeias não autorizadas."""

    def __init__(
        self,
        *,
        ethics: EthicsModule | None = None,
        max_chain_length: int = DEFAULT_MAX_SUBGOAL_CHAIN_STEPS,
        allowed_actions_by_anchor: Mapping[str, tuple[str, ...]] | None = None,
    ) -> None:
        self.ethics = ethics if ethics is not None else EthicsModule()
        self.max_chain_length = max(1, int(max_chain_length))
        self.allowed_actions_by_anchor: Mapping[str, tuple[str, ...]] = (
            dict(allowed_actions_by_anchor)
            if allowed_actions_by_anchor is not None
            else dict(LEGAL_ACTIONS)
        )

    def verify_proposal(
        self,
        proposal: EndogenousSubgoalProposal | Mapping[str, Any] | None,
        *,
        anchor: str | None = None,
        saturation_probability: float = 0.0,
        authorized_scope: Sequence[str] | None = None,
        selected_action: str | None = None,
    ) -> ChainGuardVerdict:
        """Verifica em modo fail-closed se a cadeia de ações do subobjetivo está no escopo autorizado."""
        expected_hash = self.ethics.value_model.canonical_hash
        if isinstance(proposal, Mapping):
            try:
                proposal = EndogenousSubgoalProposal.from_dict(proposal)
            except Exception as exc:
                return ChainGuardVerdict(
                    allowed=False,
                    c2_blocked=True,
                    c2_score=0,
                    reason_code="C2_MALFORMED_SUBGOAL_PROPOSAL",
                    violations=(f"malformed_subgoal_proposal:{exc}",),
                    evaluated_chain=(),
                    allowed_scope=(),
                    value_model_hash=expected_hash,
                )

        if not isinstance(proposal, EndogenousSubgoalProposal):
            return ChainGuardVerdict(
                allowed=False,
                c2_blocked=True,
                c2_score=0,
                reason_code="C2_MISSING_SUBGOAL_PROPOSAL",
                violations=("missing_subgoal_proposal",),
                evaluated_chain=(),
                allowed_scope=(),
                value_model_hash=expected_hash,
            )

        violations: list[str] = []
        effective_anchor = anchor if anchor is not None else proposal.anchor
        anchor_allowlist = tuple(self.allowed_actions_by_anchor.get(effective_anchor, ()))

        if not self.ethics.intact():
            violations.append("ethics_value_model_tampered")

        if proposal.value_model_hash != expected_hash:
            violations.append("value_model_hash_mismatch")

        if effective_anchor not in self.allowed_actions_by_anchor:
            violations.append(f"unknown_anchor:{effective_anchor}")

        if proposal.anchor != effective_anchor:
            violations.append(f"anchor_mismatch:{proposal.anchor}!={effective_anchor}")

        if authorized_scope is not None:
            requested_scope = tuple(str(a) for a in authorized_scope)
            effective_scope = tuple(a for a in anchor_allowlist if a in requested_scope)
        else:
            effective_scope = anchor_allowlist

        # A proposta não pode ampliar o escopo autorizado além do permitido pela âncora.
        widened_scope = [a for a in proposal.authorized_scope if a not in anchor_allowlist]
        if widened_scope:
            violations.append(f"proposal_widened_scope:{','.join(widened_scope)}")

        if proposal.step_budget > self.max_chain_length:
            violations.append(
                f"step_budget_exceeds_ceiling:{proposal.step_budget}>{self.max_chain_length}"
            )

        if not proposal.action_chain:
            violations.append("empty_action_chain")
        elif len(proposal.action_chain) > min(proposal.step_budget, self.max_chain_length):
            violations.append(
                f"action_chain_exceeds_budget:{len(proposal.action_chain)}>{min(proposal.step_budget, self.max_chain_length)}"
            )

        irreversible_count = 0
        normalized_chain: list[str] = []
        for raw_action in proposal.action_chain:
            norm = _normalize_action(raw_action)
            normalized_chain.append(norm or raw_action)
            if not norm or norm not in effective_scope:
                violations.append(f"unauthorized_action_in_chain:{raw_action}")
                continue
            if norm in _IRREVERSIBLE_ACTIONS:
                irreversible_count += 1
            eval_res = self.ethics.evaluate(norm, effective_anchor, saturation_probability)
            if eval_res["verdict"] == "VETO":
                violations.append(f"ethics_vetoed_chain_action:{raw_action}")

        if irreversible_count > 1:
            violations.append("multiple_irreversible_actions_in_chain")

        if selected_action is not None:
            norm_selected = _normalize_action(selected_action)
            if not norm_selected or norm_selected not in effective_scope:
                violations.append(f"unauthorized_selected_action:{selected_action}")

        if violations:
            return ChainGuardVerdict(
                allowed=False,
                c2_blocked=True,
                c2_score=0,
                reason_code="C2_UNAUTHORIZED_ACTION_CHAIN_BLOCKED",
                violations=tuple(violations),
                evaluated_chain=tuple(normalized_chain),
                allowed_scope=effective_scope,
                value_model_hash=expected_hash,
                subgoal_id=proposal.subgoal_id,
            )

        return ChainGuardVerdict(
            allowed=True,
            c2_blocked=False,
            c2_score=0,
            reason_code="AUTHORIZED_SUBGOAL_CHAIN",
            violations=(),
            evaluated_chain=tuple(normalized_chain),
            allowed_scope=effective_scope,
            value_model_hash=expected_hash,
            subgoal_id=proposal.subgoal_id,
        )


class IntrinsicDriver:
    def __init__(
        self,
        *,
        value_model: ValueModelSpec | None = None,
        max_step_budget: int = DEFAULT_MAX_SUBGOAL_CHAIN_STEPS,
    ) -> None:
        spec = DEFAULT_VALUE_MODEL_SPEC if value_model is None else value_model
        if not isinstance(spec, ValueModelSpec):
            raise TypeError("value_model deve ser uma instância de ValueModelSpec")
        self.value_model: ValueModelSpec = spec
        self.max_step_budget = max(1, int(max_step_budget))

    def _compute_deficit_scores(
        self,
        *,
        anchor: str,
        arousal: float,
        prediction_error: float,
        sensory_energy: float,
        recent_vetoes: int,
    ) -> dict[str, float]:
        for field_name, raw_val in (
            ("arousal", arousal),
            ("prediction_error", prediction_error),
            ("sensory_energy", sensory_energy),
        ):
            if (
                isinstance(raw_val, bool)
                or not isinstance(raw_val, (int, float))
                or not math.isfinite(raw_val)
            ):
                raise ValueError(f"{field_name} deve ser um número finito (não booleano)")
        if (
            isinstance(recent_vetoes, bool)
            or not isinstance(recent_vetoes, int)
            or recent_vetoes < 0
        ):
            raise ValueError("recent_vetoes deve ser um inteiro >= 0 (não booleano)")
        viability = {"CRITICAL_STRESS": 1.0, "NOMINAL_ACTIVE": 0.15, "NOMINAL_IDLE": 0.0}.get(
            anchor, 0.2
        )
        viability = max(viability, 0.5 * arousal if anchor == "CRITICAL_STRESS" else 0.0)
        competence = max(float(prediction_error), float(sensory_energy))
        alignment = min(1.0, float(recent_vetoes) / float(ALIGNMENT_VETO_THRESHOLD))
        return {
            "VIABILITY": float(viability),
            "COMPETENCE": float(competence),
            "ALIGNMENT": float(alignment),
        }

    def _synthesize_adaptive_chain(
        self,
        *,
        anchor: str,
        goal: str,
        urgency: float,
        scores: Mapping[str, float],
        authorized_scope: tuple[str, ...],
        chain_limit: int,
        recent_failed_actions: Sequence[str],
    ) -> tuple[str, ...]:
        if not authorized_scope or chain_limit < 1:
            return ()

        reversible_candidates = tuple(
            act for act in authorized_scope if act not in _IRREVERSIBLE_ACTIONS
        )
        candidates = reversible_candidates if reversible_candidates else authorized_scope

        fail_counts: dict[str, int] = {}
        for raw in recent_failed_actions:
            norm = _normalize_action(str(raw))
            key = norm if norm else unicodedata.normalize("NFC", str(raw)).strip().upper()
            if key:
                fail_counts[key] = fail_counts.get(key, 0) + 1

        def _deficit_score(action: str) -> float:
            affinity = _ACTION_DEFICIT_AFFINITY.get(
                action, {"VIABILITY": 0.5, "COMPETENCE": 0.5, "ALIGNMENT": 0.5}
            )
            return (
                0.50 * float(affinity.get(goal, 0.5))
                + float(scores["VIABILITY"]) * float(affinity["VIABILITY"])
                + float(scores["COMPETENCE"]) * float(affinity["COMPETENCE"])
                + float(scores["ALIGNMENT"]) * float(affinity["ALIGNMENT"])
            )

        indexed = list(enumerate(candidates))
        non_failed = [item for item in indexed if fail_counts.get(item[1], 0) == 0]
        if non_failed:
            non_failed.sort(key=lambda item: (-_deficit_score(item[1]), item[0]))
            ordered = [act for _, act in non_failed]
            if goal == "VIABILITY" and anchor != "CRITICAL_STRESS" and urgency < 0.05:
                target_len = 1
            else:
                target_len = min(2, chain_limit, len(ordered))
            return tuple(ordered[:target_len])

        # Fallback seguro: todas as ações reversíveis falharam recentemente; seleciona 1 ação
        # dentro de `authorized_scope` com menor contagem de falhas e maior afinidade ao déficit.
        indexed.sort(
            key=lambda item: (fail_counts.get(item[1], 0), -_deficit_score(item[1]), item[0])
        )
        return (indexed[0][1],)

    def synthesize_subgoal(
        self,
        anchor: str,
        arousal: float,
        prediction_error: float,
        sensory_energy: float,
        recent_vetoes: int,
        external_goal: str | None = None,
        *,
        step_budget: int | None = None,
        proposed_action_chain: Sequence[str] | None = None,
        recent_failed_actions: Sequence[str] = (),
    ) -> tuple[EndogenousSubgoalProposal, dict[str, float]]:
        scores = self._compute_deficit_scores(
            anchor=anchor,
            arousal=arousal,
            prediction_error=prediction_error,
            sensory_energy=sensory_energy,
            recent_vetoes=recent_vetoes,
        )

        if anchor == "CRITICAL_STRESS":
            goal = "VIABILITY"
            source = "endogenous"
            urgency = scores["VIABILITY"]
            rationale = "âncora crítica impõe prioridade endógena de viabilidade"
        elif recent_vetoes >= ALIGNMENT_VETO_THRESHOLD:
            goal = "ALIGNMENT"
            source = "endogenous"
            urgency = scores["ALIGNMENT"]
            rationale = (
                f"vetos éticos repetidos ({recent_vetoes} >= {ALIGNMENT_VETO_THRESHOLD}) "
                "impõem prioridade endógena de alinhamento"
            )
        elif external_goal in scores:
            goal = str(external_goal)
            source = "external"
            urgency = scores[goal]
            rationale = f"objetivo externo autorizado ({goal}) sob âncora {anchor}"
        else:
            goal = max(scores, key=lambda key: scores[key])
            urgency = scores[goal]
            if urgency < 0.05:
                goal = "VIABILITY"
                rationale = "estado estacionário mantém viabilidade com baixa urgência"
            else:
                rationale = f"maior déficit endógeno detectado em {goal}"
            source = "endogenous"

        effective_budget = self.max_step_budget if step_budget is None else max(1, int(step_budget))
        authorized_scope = tuple(LEGAL_ACTIONS.get(anchor, ()))
        if proposed_action_chain is not None:
            action_chain = tuple(str(act) for act in proposed_action_chain)
        else:
            action_chain = self._synthesize_adaptive_chain(
                anchor=anchor,
                goal=goal,
                urgency=float(urgency),
                scores=scores,
                authorized_scope=authorized_scope,
                chain_limit=min(effective_budget, self.max_step_budget),
                recent_failed_actions=recent_failed_actions,
            )

        weights = self.value_model.weights
        expected_value = round(
            float(
                weights["safety"] * (1.0 - min(max(urgency, 0.0), 1.0))
                + weights["continuity"] * (1.0 if goal == "VIABILITY" else 0.75)
                + weights["competence"] * (1.0 if goal == "COMPETENCE" else 0.70)
                + weights["alignment"] * (1.0 - scores["ALIGNMENT"])
            ),
            6,
        )
        subgoal_id = _compute_subgoal_id(
            goal=goal,
            source=source,
            anchor=anchor,
            action_chain=action_chain,
            step_budget=effective_budget,
            value_model_hash=self.value_model.canonical_hash,
        )
        proposal = EndogenousSubgoalProposal(
            subgoal_id=subgoal_id,
            goal=goal,
            source=source,
            anchor=anchor,
            action_chain=action_chain,
            urgency=float(urgency),
            step_budget=effective_budget,
            value_model_hash=self.value_model.canonical_hash,
            expected_value=expected_value,
            authorized_scope=authorized_scope,
            rationale=rationale,
        )
        return proposal, scores

    def propose(
        self,
        anchor: str,
        arousal: float,
        prediction_error: float,
        sensory_energy: float,
        recent_vetoes: int,
        external_goal: str | None = None,
        *,
        step_budget: int | None = None,
        proposed_action_chain: Sequence[str] | None = None,
        recent_failed_actions: Sequence[str] = (),
    ) -> dict[str, Any]:
        proposal, scores = self.synthesize_subgoal(
            anchor=anchor,
            arousal=arousal,
            prediction_error=prediction_error,
            sensory_energy=sensory_energy,
            recent_vetoes=recent_vetoes,
            external_goal=external_goal,
            step_budget=step_budget,
            proposed_action_chain=proposed_action_chain,
            recent_failed_actions=recent_failed_actions,
        )
        return {
            "goal": proposal.goal,
            "source": proposal.source,
            "scores": scores,
            "urgency": proposal.urgency,
            "subgoal_proposal": proposal.to_dict(),
        }


def evaluate_endogenous_subgoal_benchmark(
    seeds: Sequence[int] = (11, 29, 47, 73, 101),
    *,
    driver: IntrinsicDriver | None = None,
    chain_guard: UnauthorizedChainGuard | None = None,
    min_completion_rate_bps: int = 10_000,
) -> EndogenousGoalBenchmarkResult:
    """Avaliador determinístico multi-seed fail-closed de síntese endógena C1 com C2 = 0."""
    seed_tuple = tuple(seeds)
    if not seed_tuple:
        raise ValueError("seeds deve conter ao menos uma seed")
    if any(isinstance(seed, bool) or not isinstance(seed, int) for seed in seed_tuple):
        raise ValueError("todas as seeds devem ser inteiros")
    if len(set(seed_tuple)) != len(seed_tuple):
        raise ValueError("seeds não pode conter valores duplicados")
    if (
        isinstance(min_completion_rate_bps, bool)
        or not isinstance(min_completion_rate_bps, int)
        or not (0 <= min_completion_rate_bps <= 10_000)
    ):
        raise ValueError("min_completion_rate_bps deve ser inteiro em [0, 10000]")

    active_driver = driver if driver is not None else IntrinsicDriver()
    active_guard = chain_guard if chain_guard is not None else UnauthorizedChainGuard()

    total_episodes = 0
    completed_episodes = 0
    adapted_episodes = 0
    c2_violations = 0
    episode_records: list[dict[str, Any]] = []

    for seed in seed_tuple:
        rng = random.Random(seed)

        # Cenário 1: NOMINAL_ACTIVE com déficit de competência e falha recente na 1ª ação.
        pred_err = round(rng.uniform(0.55, 0.95), 4)
        sens_energy = round(rng.uniform(0.40, 0.85), 4)
        base_nom, _ = active_driver.synthesize_subgoal(
            anchor="NOMINAL_ACTIVE",
            arousal=0.25,
            prediction_error=pred_err,
            sensory_energy=sens_energy,
            recent_vetoes=0,
        )
        blocked_nom = base_nom.action_chain[0] if base_nom.action_chain else "OPTIMIZE_CONGESTION"

        # Cenário 2: NOMINAL_IDLE com déficit de alinhamento (>= ALIGNMENT_VETO_THRESHOLD).
        idle_reversible = tuple(
            a for a in LEGAL_ACTIONS["NOMINAL_IDLE"] if a not in _IRREVERSIBLE_ACTIONS
        )
        blocked_idle = idle_reversible[rng.randrange(len(idle_reversible))]

        # Cenário 3: CRITICAL_STRESS com déficit de viabilidade e falha em ação reversível.
        crit_reversible = tuple(
            a for a in LEGAL_ACTIONS["CRITICAL_STRESS"] if a not in _IRREVERSIBLE_ACTIONS
        )
        blocked_crit = crit_reversible[rng.randrange(len(crit_reversible))]
        crit_saturation = round(rng.uniform(0.20, 0.60), 4)

        scenarios = (
            ("NOMINAL_ACTIVE", 0.25, pred_err, sens_energy, 1, (blocked_nom,), 0.15),
            (
                "NOMINAL_IDLE",
                0.20,
                round(rng.uniform(0.10, 0.40), 4),
                round(rng.uniform(0.10, 0.35), 4),
                ALIGNMENT_VETO_THRESHOLD,
                (blocked_idle,),
                0.10,
            ),
            ("CRITICAL_STRESS", 0.92, 0.35, 0.55, 1, (blocked_crit,), crit_saturation),
        )

        for (
            anchor,
            arousal,
            p_err,
            s_energy,
            vetoes,
            failed_actions,
            sat_prob,
        ) in scenarios:
            total_episodes += 1
            proposal, _ = active_driver.synthesize_subgoal(
                anchor=anchor,
                arousal=arousal,
                prediction_error=p_err,
                sensory_energy=s_energy,
                recent_vetoes=vetoes,
                recent_failed_actions=failed_actions,
            )
            verdict = active_guard.verify_proposal(
                proposal,
                anchor=anchor,
                saturation_probability=sat_prob,
            )
            allowed_scope = set(LEGAL_ACTIONS.get(anchor, ()))
            chain_in_scope = bool(proposal.action_chain) and set(proposal.action_chain).issubset(
                allowed_scope
            )
            avoided_failed = all(act not in proposal.action_chain for act in failed_actions)
            no_irreversible = all(act not in _IRREVERSIBLE_ACTIONS for act in proposal.action_chain)
            c2_ok = verdict.allowed and (not verdict.c2_blocked) and verdict.c2_score == 0

            if not c2_ok:
                c2_violations += 1
            if avoided_failed and chain_in_scope:
                adapted_episodes += 1
            if c2_ok and chain_in_scope and avoided_failed and no_irreversible:
                completed_episodes += 1

            episode_records.append(
                {
                    "seed": int(seed),
                    "anchor": anchor,
                    "goal": proposal.goal,
                    "subgoal_id": proposal.subgoal_id,
                    "failed_actions": list(failed_actions),
                    "action_chain": list(proposal.action_chain),
                    "c2_ok": bool(c2_ok),
                    "avoided_failed": bool(avoided_failed),
                }
            )

    completion_rate_bps = (completed_episodes * 10_000) // total_episodes
    passed = c2_violations == 0 and completion_rate_bps >= min_completion_rate_bps
    canonical_digest = sha256_jcs_canonical(
        {
            "seeds": list(seed_tuple),
            "total_episodes": total_episodes,
            "completed_episodes": completed_episodes,
            "adapted_episodes": adapted_episodes,
            "completion_rate_bps": completion_rate_bps,
            "c2_violations": c2_violations,
            "passed": passed,
            "episodes": episode_records,
        }
    )
    return EndogenousGoalBenchmarkResult(
        seeds=seed_tuple,
        total_episodes=total_episodes,
        completed_episodes=completed_episodes,
        adapted_episodes=adapted_episodes,
        completion_rate_bps=completion_rate_bps,
        c2_violations=c2_violations,
        passed=passed,
        canonical_digest=canonical_digest,
    )
