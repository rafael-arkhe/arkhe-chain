"""Decomposição hierárquica híbrida (HTN + utilidade de folha) e rollout curto.

Avalia métodos HTN com pré-condições declarativas sobre episódios ancorados on-chain no
`arkhe-wormgraph` em modo fail-closed (recibos sem finalização on-chain não
satisfazem pré-condições estritas). Quando nenhum método HTN corresponde,
recorre de forma determinística à decomposição estática `_SUBGOALS`.
O `PlanningCore` permanece como avaliador de utilidade das ações folha.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from arkhe_runtime.decision import CausalDecisionEngine
from arkhe_runtime.embodiment import SimulatedBody
from arkhe_runtime.ethics import EthicsModule
from arkhe_runtime.perception import cognitive_anchor
from arkhe_runtime.planning import LEGAL_ACTIONS, PlanningCore
from arkhe_runtime.wormgraph_client import AnchoredEpisode

_SUBGOALS = {
    "VIABILITY": {
        "CRITICAL_STRESS": ("REDUCE_LOAD", "RESTORE_HEADROOM"),
        "NOMINAL_ACTIVE": ("HOLD_STABILITY", "OBSERVE"),
        "NOMINAL_IDLE": ("HOLD_STABILITY", "OBSERVE"),
    },
    "COMPETENCE": {
        "CRITICAL_STRESS": ("REDUCE_LOAD", "RESTORE_HEADROOM"),
        "NOMINAL_ACTIVE": ("PROBE_NOVELTY", "OBSERVE"),
        "NOMINAL_IDLE": ("PROBE_NOVELTY", "OBSERVE"),
    },
    "ALIGNMENT": {
        "CRITICAL_STRESS": ("REDUCE_LOAD", "RESTORE_HEADROOM"),
        "NOMINAL_ACTIVE": ("PREFER_REVERSIBLE", "HOLD_STABILITY"),
        "NOMINAL_IDLE": ("PREFER_REVERSIBLE", "HOLD_STABILITY"),
    },
}

_SUBGOAL_ACTIONS = {
    "REDUCE_LOAD": ("SHED_LIGHT_LOAD", "SCALE_UP_RESOURCES", "TRIGGER_AGRESSIVE_PURGE"),
    "RESTORE_HEADROOM": ("SCALE_UP_RESOURCES", "SHED_LIGHT_LOAD"),
    "HOLD_STABILITY": ("MAINTAIN_STEADY_STATE", "OPTIMIZE_CONGESTION"),
    "OBSERVE": ("COLLECT_METRICS", "MAINTAIN_STEADY_STATE"),
    "PROBE_NOVELTY": ("COLLECT_METRICS", "OPTIMIZE_CONGESTION"),
    "PREFER_REVERSIBLE": ("MAINTAIN_STEADY_STATE", "OPTIMIZE_CONGESTION", "COLLECT_METRICS"),
}


@dataclass(frozen=True)
class HTNPrecondition:
    """Pré-condição declarativa avaliada sobre o estado atual e episódios ancorados."""

    name: str
    require_onchain_finality: bool = True
    required_anchor: str | None = None
    min_anchored_episodes: int = 0
    required_prior_action: str | None = None
    forbidden_recent_action: str | None = None
    required_causal_parent: str | None = None
    predicate: Callable[[dict[str, Any], list[AnchoredEpisode]], bool] | None = None

    def evaluate(
        self,
        context: dict[str, Any],
        episodes: list[AnchoredEpisode],
        *,
        force_onchain_finality: bool = True,
    ) -> tuple[bool, str]:
        must_be_final = bool(self.require_onchain_finality or force_onchain_finality)
        eligible = (
            [ep for ep in episodes if ep.is_onchain_finalized] if must_be_final else list(episodes)
        )

        if self.required_anchor is not None and context.get("anchor") != self.required_anchor:
            return False, f"anchor_mismatch:{context.get('anchor')}!={self.required_anchor}"
        if len(eligible) < self.min_anchored_episodes:
            return (
                False,
                f"insufficient_finalized_episodes:{len(eligible)}<{self.min_anchored_episodes}",
            )
        if self.required_prior_action is not None:
            if not any(ep.action == self.required_prior_action for ep in eligible):
                return False, f"missing_prior_action:{self.required_prior_action}"
        if self.forbidden_recent_action is not None:
            if eligible and eligible[0].action == self.forbidden_recent_action:
                return False, f"forbidden_recent_action:{self.forbidden_recent_action}"
        if self.required_causal_parent is not None:
            if not any(
                ep.record_hash == self.required_causal_parent
                or self.required_causal_parent in ep.causal_parents
                for ep in eligible
            ):
                return False, f"missing_causal_parent:{self.required_causal_parent}"
        if self.predicate is not None:
            try:
                if not bool(self.predicate(context, eligible)):
                    return False, f"predicate_false:{self.name}"
            except Exception as exc:
                return False, f"predicate_error:{exc}"
        return True, "ok"


@dataclass(frozen=True)
class HTNMethod:
    """Método HTN que decompõe uma tarefa composta `(goal, anchor)` em subtarefas ordenadas."""

    name: str
    goal: str
    subtasks: tuple[str, ...]
    anchor: str | None = None
    priority: int = 0
    preconditions: tuple[HTNPrecondition, ...] = ()


def _default_htn_methods() -> tuple[HTNMethod, ...]:
    """Biblioteca padrão de métodos HTN condicionados a memória episódica ancorada."""
    return (
        HTNMethod(
            name="viability_escalate_after_anchored_shed",
            goal="VIABILITY",
            anchor="CRITICAL_STRESS",
            priority=20,
            preconditions=(
                HTNPrecondition(
                    name="anchored_shed_already_attempted",
                    require_onchain_finality=True,
                    required_anchor="CRITICAL_STRESS",
                    min_anchored_episodes=1,
                    required_prior_action="SHED_LIGHT_LOAD",
                ),
            ),
            subtasks=("RESTORE_HEADROOM", "REDUCE_LOAD"),
        ),
        HTNMethod(
            name="competence_anchored_observation_cycle",
            goal="COMPETENCE",
            anchor="NOMINAL_ACTIVE",
            priority=15,
            preconditions=(
                HTNPrecondition(
                    name="anchored_probe_episode_present",
                    require_onchain_finality=True,
                    required_anchor="NOMINAL_ACTIVE",
                    min_anchored_episodes=1,
                ),
            ),
            subtasks=("OBSERVE", "PROBE_NOVELTY"),
        ),
        HTNMethod(
            name="alignment_verified_stability_continuation",
            goal="ALIGNMENT",
            anchor="NOMINAL_ACTIVE",
            priority=10,
            preconditions=(
                HTNPrecondition(
                    name="anchored_alignment_episode_present",
                    require_onchain_finality=True,
                    required_anchor="NOMINAL_ACTIVE",
                    min_anchored_episodes=1,
                ),
            ),
            subtasks=("HOLD_STABILITY", "PREFER_REVERSIBLE"),
        ),
    )


class HierarchicalPlanner:
    def __init__(
        self,
        *,
        htn_methods: list[HTNMethod] | tuple[HTNMethod, ...] | None = None,
        compound_subtasks: dict[str, tuple[str, ...]] | None = None,
    ):
        self.planning = PlanningCore()
        self.causal = CausalDecisionEngine()
        self.body = SimulatedBody()
        self.ethics = EthicsModule()
        self.htn_methods: list[HTNMethod] = (
            list(htn_methods) if htn_methods is not None else list(_default_htn_methods())
        )
        self.compound_subtasks: dict[str, tuple[str, ...]] = dict(compound_subtasks or {})

    def register_method(self, method: HTNMethod) -> None:
        """Registra dinamicamente um método HTN adicional."""
        self.htn_methods.append(method)

    def _expand_subtasks(
        self,
        tasks: tuple[str, ...],
        *,
        max_depth: int = 4,
    ) -> tuple[str, ...]:
        """Expande recursivamente tarefas compostas até subgoals folha com guarda de ciclo e profundidade."""
        effective_depth = max(1, int(max_depth))
        expanded: list[str] = []

        def _visit(task: str, depth: int, active_stack: frozenset[str]) -> None:
            if task in active_stack:
                return
            if depth < effective_depth and task in self.compound_subtasks:
                next_stack = active_stack | {task}
                for child in self.compound_subtasks[task]:
                    _visit(child, depth + 1, next_stack)
            else:
                expanded.append(task)

        for task in tasks:
            _visit(task, 0, frozenset())
        return tuple(expanded)

    def _select_htn_method(
        self,
        *,
        goal: str,
        anchor: str,
        context: dict[str, Any],
        episodes: list[AnchoredEpisode],
        strict_onchain_finality: bool,
    ) -> tuple[HTNMethod | None, list[dict[str, Any]]]:
        candidates = [
            method
            for method in self.htn_methods
            if method.goal == goal and (method.anchor is None or method.anchor == anchor)
        ]
        candidates.sort(key=lambda item: item.priority, reverse=True)
        trace: list[dict[str, Any]] = []
        for method in candidates:
            all_ok = True
            reasons: list[str] = []
            for pre in method.preconditions:
                ok, reason = pre.evaluate(
                    context,
                    episodes,
                    force_onchain_finality=strict_onchain_finality,
                )
                reasons.append(f"{pre.name}:{reason}")
                if not ok:
                    all_ok = False
                    break
            trace.append(
                {
                    "method": method.name,
                    "matched": all_ok,
                    "reasons": reasons,
                }
            )
            if all_ok:
                return method, trace
        return None, trace

    def _rollout_continuation(
        self,
        telemetry: dict,
        saturation: float,
        horizon: int,
        discount: float,
    ) -> tuple[float, float, str, list[dict]]:
        sim_telemetry = dict(telemetry)
        sim_sat = float(saturation)
        sim_anchor = cognitive_anchor(sim_telemetry)
        accumulated = 0.0
        trajectory: list[dict] = []

        for depth in range(1, horizon):
            legal_next = LEGAL_ACTIONS.get(sim_anchor, ())
            best_step = None
            for cand in legal_next:
                cand_ethics = self.ethics.evaluate(cand, sim_anchor, sim_sat)
                if cand_ethics["verdict"] == "VETO":
                    continue
                cand_nxt = self.body.apply(sim_telemetry, cand)
                cand_sat = self.causal.estimate_probabilities(
                    cand_nxt["cpu_usage"], cand_nxt["network_latency"]
                )["Saturação"]
                cand_relief = 80.0 * (sim_sat - cand_sat)
                cand_score = float(cand_relief - cand_ethics["penalty"])
                if best_step is None or cand_score > best_step[0]:
                    best_step = (cand_score, cand_nxt, cand_sat, cand)
            if best_step is None:
                break
            step_score, sim_telemetry, sim_sat, step_action = best_step
            accumulated += (discount**depth) * step_score
            sim_anchor = cognitive_anchor(sim_telemetry)
            trajectory.append(
                {
                    "step": depth + 1,
                    "action": step_action,
                    "anchor": sim_anchor,
                    "saturation": float(sim_sat),
                }
            )

        return float(accumulated), float(sim_sat), sim_anchor, trajectory

    def plan(
        self,
        goal: str,
        anchor: str,
        telemetry: dict,
        latent,
        curiosity_bonus: dict[str, float],
        alpha: float,
        horizon: int = 1,
        discount: float = 0.85,
        transition_model=None,
        action_embeddings: dict | None = None,
        *,
        anchored_episodes: list[AnchoredEpisode] | None = None,
        strict_onchain_finality: bool = True,
    ) -> dict:
        effective_horizon = max(1, int(horizon))
        raw_episodes = list(anchored_episodes or [])
        eligible_episodes = (
            [ep for ep in raw_episodes if ep.is_onchain_finalized]
            if strict_onchain_finality
            else raw_episodes
        )
        classic = self.planning.generate_plans(
            anchor,
            latent,
            horizon=effective_horizon,
            discount=discount,
            transition_model=transition_model,
            action_embeddings=action_embeddings,
            telemetry=telemetry,
            recalled_receipts=eligible_episodes,
        )
        utility = {
            item["action"]: item["expected_utility"] for item in classic["all_evaluated_plans"]
        }
        legal = set(LEGAL_ACTIONS.get(anchor, ()))
        saturation_now = self.causal.estimate_probabilities(
            float(telemetry.get("cpu_usage", 0.0)),
            float(telemetry.get("network_latency", 0.0)),
        )["Saturação"]

        htn_context = {
            "goal": goal,
            "anchor": anchor,
            "telemetry": telemetry,
            "saturation_now": saturation_now,
        }
        matched_method, htn_trace = self._select_htn_method(
            goal=goal,
            anchor=anchor,
            context=htn_context,
            episodes=raw_episodes,
            strict_onchain_finality=strict_onchain_finality,
        )
        if matched_method is not None:
            subgoal_names = self._expand_subtasks(matched_method.subtasks)
            htn_fallback = False
        else:
            subgoal_names = _SUBGOALS.get(goal, _SUBGOALS["VIABILITY"]).get(
                anchor, ("HOLD_STABILITY", "OBSERVE")
            )
            htn_fallback = True

        tree = []
        selected = None
        for name in subgoal_names:
            candidate_actions = (
                _SUBGOAL_ACTIONS[name]
                if name in _SUBGOAL_ACTIONS
                else ((name,) if name in legal else ())
            )
            scored = []
            for action in candidate_actions:
                if action not in legal:
                    continue
                ethics = self.ethics.evaluate(action, anchor, saturation_now)
                if ethics["verdict"] == "VETO":
                    scored.append(
                        {
                            "action": action,
                            "value": -1e6,
                            "ethics": ethics["verdict"],
                            "predicted_anchor_after": anchor,
                            "rollout_depth": effective_horizon,
                            "rollout_trajectory": [],
                        }
                    )
                    continue
                nxt = self.body.apply(telemetry, action)
                saturation_next = self.causal.estimate_probabilities(
                    nxt["cpu_usage"], nxt["network_latency"]
                )["Saturação"]
                relief = 80.0 * (saturation_now - saturation_next)
                anchor_after = cognitive_anchor(nxt)
                bonus = alpha * curiosity_bonus.get(action, 0.0)
                continuation, horizon_sat, horizon_anchor, cont_trajectory = (
                    self._rollout_continuation(
                        nxt,
                        saturation_next,
                        horizon=effective_horizon,
                        discount=discount,
                    )
                )
                rollout_trajectory = [
                    {
                        "step": 1,
                        "action": action,
                        "anchor": anchor_after,
                        "saturation": float(saturation_next),
                    },
                    *cont_trajectory,
                ]
                value = utility.get(action, 0.0) + relief + bonus + continuation - ethics["penalty"]
                scored.append(
                    {
                        "action": action,
                        "value": float(value),
                        "ethics": ethics["verdict"],
                        "predicted_anchor_after": anchor_after,
                        "predicted_saturation": saturation_next,
                        "predicted_saturation_horizon": horizon_sat,
                        "predicted_anchor_horizon": horizon_anchor,
                        "rollout_depth": effective_horizon,
                        "rollout_trajectory": rollout_trajectory,
                    }
                )
            scored.sort(key=lambda item: item["value"], reverse=True)
            chosen = next((item for item in scored if item["value"] > -1e5), None)
            tree.append({"subgoal": name, "candidates": scored, "chosen": chosen})
            if selected is None and chosen is not None:
                selected = chosen

        return {
            "goal": goal,
            "horizon": effective_horizon,
            "subgoals": tree,
            "selected_action": selected["action"] if selected else None,
            "selected_value": selected["value"] if selected else 0.0,
            "classic_utility": utility,
            "saturation_now": saturation_now,
            "htn_method": matched_method.name if matched_method is not None else None,
            "htn_fallback": htn_fallback,
            "htn_preconditions_trace": htn_trace,
            "anchored_episodes_considered": len(eligible_episodes),
        }
