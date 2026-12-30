"""Planejador hierárquico HTN (Hierarchical Task Network) com pré-condições,
recursão limitada e recall episódico baseado em recibos `ReceiptAnchored`.

Substitui os mapas estáticos `_SUBGOALS` e `_SUBGOAL_ACTIONS` por um registro
explícito de tarefas compostas, métodos com pré-condições e tarefas primitivas.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from typing import Any

from arkhe_runtime.decision import CausalDecisionEngine
from arkhe_runtime.embodiment import SimulatedBody
from arkhe_runtime.episodic_memory import AnchoredReceipt, EpisodicMemoryAdapter
from arkhe_runtime.ethics import EthicsModule
from arkhe_runtime.htn_registry import (
    DEFAULT_MAX_HTN_BRANCHING,
    DEFAULT_MAX_HTN_DEPTH,
    EpisodicRecordView,
    HTNDecompositionResult,
    HTNMethod,
    HTNPrecondition,
    HTNPrimitiveTask,
    HTNRegistry,
    HTNState,
    _default_htn_methods,
    build_default_htn_registry,
    normalize_episodic_record,
)
from arkhe_runtime.perception import cognitive_anchor
from arkhe_runtime.planning import LEGAL_ACTIONS, PlanningCore
from arkhe_runtime.wormgraph_client import AnchoredEpisode

__all__ = [
    "DEFAULT_MAX_HTN_BRANCHING",
    "DEFAULT_MAX_HTN_DEPTH",
    "EpisodicRecordView",
    "HTNDecompositionResult",
    "HTNMethod",
    "HTNPrecondition",
    "HTNPrimitiveTask",
    "HTNRegistry",
    "HTNState",
    "HierarchicalPlanner",
    "_default_htn_methods",
    "build_default_htn_registry",
    "normalize_episodic_record",
]


def _require_finite_float(value: Any, *, field_name: str) -> float:
    """Valida escalar numérico finito em modo fail-closed, rejeitando `bool` e `NaN`/`±Inf`."""
    if isinstance(value, bool):
        raise ValueError(f"{field_name} não pode ser bool (recebido: {value!r})")
    try:
        numeric = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} deve ser número finito (recebido: {value!r})") from exc
    if not math.isfinite(numeric):
        raise ValueError(f"{field_name} deve ser número finito (recebido: {value!r})")
    return numeric


class HierarchicalPlanner:
    def __init__(
        self,
        htn_registry: HTNRegistry | None = None,
        *,
        htn_methods: Sequence[HTNMethod] | None = None,
        compound_subtasks: Mapping[str, tuple[str, ...]] | None = None,
        max_htn_depth: int = DEFAULT_MAX_HTN_DEPTH,
        max_branching: int = DEFAULT_MAX_HTN_BRANCHING,
    ):
        self.planning = PlanningCore()
        self.causal = CausalDecisionEngine()
        self.body = SimulatedBody()
        self.ethics = EthicsModule()
        self.htn_registry = (
            htn_registry if htn_registry is not None else build_default_htn_registry()
        )
        self.htn_methods: list[HTNMethod] = (
            list(htn_methods) if htn_methods is not None else list(_default_htn_methods())
        )
        self.compound_subtasks: dict[str, tuple[str, ...]] = dict(compound_subtasks or {})
        self.max_htn_depth = max(1, int(max_htn_depth))
        self.max_branching = max(1, int(max_branching))

    def register_method(self, method: HTNMethod) -> None:
        """Registra dinamicamente um método HTN adicional."""
        self.htn_methods.append(method)

    @staticmethod
    def _summarize_recalled(recalled: Sequence[Any]) -> dict[str, dict[str, Any]]:
        """Agrega desfechos por ação delegando `AnchoredReceipt` ao `EpisodicMemoryAdapter`."""
        anchored_receipts = [item for item in recalled if isinstance(item, AnchoredReceipt)]
        for receipt in anchored_receipts:
            if receipt.reward is not None:
                _require_finite_float(receipt.reward, field_name="reward")
        summary = (
            EpisodicMemoryAdapter.summarize_action_outcomes(anchored_receipts)
            if anchored_receipts
            else {}
        )
        for item in recalled:
            if isinstance(item, AnchoredReceipt):
                continue
            view = normalize_episodic_record(item)
            if not view.action:
                continue
            entry = summary.setdefault(
                view.action,
                {
                    "count": 0,
                    "last_sequence": 0,
                    "last_outcome": None,
                    "rewards": [],
                    "avg_reward": 0.0,
                    "receipt_hashes": [],
                },
            )
            entry["count"] += 1
            if view.sequence >= entry["last_sequence"]:
                entry["last_sequence"] = view.sequence
                entry["last_outcome"] = view.outcome
            if view.reward is not None:
                reward_val = _require_finite_float(view.reward, field_name="reward")
                entry["rewards"].append(reward_val)
                entry["avg_reward"] = sum(entry["rewards"]) / len(entry["rewards"])
            if view.record_hash:
                entry["receipt_hashes"].append(view.record_hash)
        return summary

    def _expand_subtasks(
        self,
        tasks: tuple[str, ...],
        *,
        max_depth: int = DEFAULT_MAX_HTN_DEPTH,
        max_branching: int = DEFAULT_MAX_HTN_BRANCHING,
    ) -> tuple[tuple[str, ...], bool]:
        """Expande recursivamente tarefas compostas com profundidade, ramificação e ciclo limitados."""
        effective_depth = max(1, int(max_depth))
        effective_branching = max(1, int(max_branching))
        expanded: list[str] = []
        max_depth_reached = False

        def _visit(task: str, depth: int, active_stack: frozenset[str]) -> None:
            nonlocal max_depth_reached
            if len(expanded) >= effective_branching:
                return
            if task in active_stack:
                max_depth_reached = True
                return
            if task in self.compound_subtasks:
                if depth >= effective_depth:
                    max_depth_reached = True
                    return
                next_stack = active_stack | {task}
                for child in self.compound_subtasks[task][:effective_branching]:
                    _visit(child, depth + 1, next_stack)
            else:
                expanded.append(task)

        for task in tasks[:effective_branching]:
            _visit(task, 0, frozenset())
        return tuple(expanded), max_depth_reached

    def _select_htn_method(
        self,
        *,
        goal: str,
        anchor: str,
        context: dict[str, Any],
        episodes: Sequence[AnchoredEpisode | AnchoredReceipt | Mapping[str, Any]],
        strict_onchain_finality: bool,
    ) -> tuple[HTNMethod | None, list[dict[str, Any]]]:
        candidates = [
            method
            for method in self.htn_methods
            if (method.goal == goal or method.task == goal)
            and (method.anchor is None or method.anchor == anchor)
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
        sim_sat = _require_finite_float(saturation, field_name="saturation")
        discount_val = _require_finite_float(discount, field_name="discount")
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
                cand_score = _require_finite_float(
                    cand_relief - cand_ethics["penalty"], field_name="cand_score"
                )
                if best_step is None or cand_score > best_step[0]:
                    best_step = (cand_score, cand_nxt, cand_sat, cand)
            if best_step is None:
                break
            step_score, sim_telemetry, sim_sat, step_action = best_step
            accumulated = _require_finite_float(
                accumulated + (discount_val**depth) * step_score,
                field_name="accumulated",
            )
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
        recalled_receipts: Sequence[Any] | None = None,
        max_htn_depth: int | None = None,
        max_branching: int | None = None,
        *,
        anchored_episodes: Sequence[AnchoredEpisode | AnchoredReceipt | Mapping[str, Any]]
        | None = None,
        strict_onchain_finality: bool = True,
        action_penalties: Mapping[str, float] | None = None,
        social_context: Mapping[str, Any] | None = None,
        task_embedding: Any | None = None,
        schema_digest: str | None = None,
    ) -> dict:
        task_domain_id: str | None = None
        resolved_schema_digest: str | None = None
        if task_embedding is not None:
            raw_domain = getattr(task_embedding, "domain_id", None)
            raw_digest = getattr(task_embedding, "schema_digest", None)
            if not isinstance(raw_domain, str) or not raw_domain.strip():
                raise ValueError("`task_embedding.domain_id` deve ser não vazio")
            if not isinstance(raw_digest, str) or not raw_digest.strip():
                raise ValueError("`task_embedding.schema_digest` deve ser não vazio")
            task_domain_id = raw_domain.strip()
            resolved_schema_digest = raw_digest.strip()
        if schema_digest is not None:
            cleaned_digest = schema_digest.strip() if isinstance(schema_digest, str) else ""
            if not cleaned_digest:
                raise ValueError("`schema_digest` deve ser uma string não vazia")
            if resolved_schema_digest is not None and resolved_schema_digest != cleaned_digest:
                raise ValueError(
                    "`schema_digest` explícito diverge de `task_embedding.schema_digest`"
                )
            resolved_schema_digest = cleaned_digest

        alpha_val = _require_finite_float(alpha, field_name="alpha")
        discount_val = _require_finite_float(discount, field_name="discount")
        validated_curiosity_bonus = {
            act_name: _require_finite_float(raw_bonus, field_name=f"curiosity_bonus[{act_name!r}]")
            for act_name, raw_bonus in (curiosity_bonus or {}).items()
        }
        validated_action_penalties = {
            act_name: _require_finite_float(
                raw_penalty, field_name=f"action_penalties[{act_name!r}]"
            )
            for act_name, raw_penalty in (action_penalties or {}).items()
        }

        effective_horizon = max(1, int(horizon))
        effective_depth = (
            self.max_htn_depth if max_htn_depth is None else max(1, int(max_htn_depth))
        )
        effective_branching = (
            self.max_branching if max_branching is None else max(1, int(max_branching))
        )
        recalled_tuple = tuple(recalled_receipts or ())
        raw_episodes = list(anchored_episodes or ())
        eligible_episodes = (
            [ep for ep in raw_episodes if normalize_episodic_record(ep).is_onchain_finalized]
            if strict_onchain_finality
            else list(raw_episodes)
        )
        combined_recalled = recalled_tuple + tuple(eligible_episodes)

        classic = self.planning.generate_plans(
            anchor,
            latent,
            horizon=effective_horizon,
            discount=discount_val,
            transition_model=transition_model,
            action_embeddings=action_embeddings,
            telemetry=telemetry,
            recalled_receipts=combined_recalled,
        )
        utility = {
            item["action"]: item["expected_utility"] for item in classic["all_evaluated_plans"]
        }
        legal = frozenset(LEGAL_ACTIONS.get(anchor, ()))
        saturation_now = self.causal.estimate_probabilities(
            float(telemetry.get("cpu_usage", 0.0)),
            float(telemetry.get("network_latency", 0.0)),
        )["Saturação"]

        action_outcomes = self._summarize_recalled(combined_recalled)
        htn_state = HTNState(
            goal=goal,
            anchor=anchor,
            telemetry=telemetry,
            saturation=float(saturation_now),
            legal_actions=legal,
            recalled_receipts=combined_recalled,
            action_outcomes=action_outcomes,
            task_domain_id=task_domain_id,
            task_schema_digest=resolved_schema_digest,
        )

        htn_context = {
            "goal": goal,
            "anchor": anchor,
            "telemetry": telemetry,
            "saturation_now": saturation_now,
            "task_domain_id": task_domain_id,
            "task_schema_digest": resolved_schema_digest,
        }
        matched_method, htn_trace = self._select_htn_method(
            goal=goal,
            anchor=anchor,
            context=htn_context,
            episodes=raw_episodes,
            strict_onchain_finality=strict_onchain_finality,
        )

        if matched_method is not None:
            expanded_names, expanded_depth_hit = self._expand_subtasks(
                matched_method.subtasks,
                max_depth=effective_depth,
                max_branching=effective_branching,
            )
            resolved_primitives: list[HTNPrimitiveTask] = []
            for name in expanded_names:
                prim = self.htn_registry.get_primitive(name)
                if prim is not None:
                    resolved_primitives.append(
                        HTNPrimitiveTask(
                            name=prim.name,
                            candidate_actions=prim.candidate_actions[:effective_branching],
                            precondition=prim.precondition,
                        )
                    )
                elif name in legal:
                    resolved_primitives.append(
                        HTNPrimitiveTask(name=name, candidate_actions=(name,))
                    )
            skipped_from_trace = tuple(item["method"] for item in htn_trace if not item["matched"])
            decomposition = HTNDecompositionResult(
                primitives=tuple(resolved_primitives),
                applied_methods=(matched_method.name,),
                skipped_methods=skipped_from_trace,
                max_depth_reached=expanded_depth_hit,
            )
            htn_fallback = False
            htn_method_name: str | None = matched_method.name
        else:
            decomposition = self.htn_registry.decompose(
                goal,
                htn_state,
                max_depth=effective_depth,
                max_branching=effective_branching,
            )
            if not decomposition.primitives and goal != "VIABILITY":
                decomposition = self.htn_registry.decompose(
                    "VIABILITY",
                    htn_state,
                    max_depth=effective_depth,
                    max_branching=effective_branching,
                )
            htn_fallback = True
            htn_method_name = None

        social_map = social_context if isinstance(social_context, Mapping) else {}
        raw_social_bias = social_map.get("action_bias")
        social_action_bias = (
            {
                act_name: _require_finite_float(
                    raw_bias, field_name=f"social_action_bias[{act_name!r}]"
                )
                for act_name, raw_bias in raw_social_bias.items()
            }
            if isinstance(raw_social_bias, Mapping)
            else {}
        )
        social_act = social_map.get("act")
        selected_delegation_peer = social_map.get("selected_delegation_peer")
        raw_peer_weights = social_map.get("peer_weights")
        peer_cooperation_weights = (
            dict(raw_peer_weights) if isinstance(raw_peer_weights, Mapping) else {}
        )

        tree = []
        selected = None
        for primitive in decomposition.primitives:
            scored = []
            for action in primitive.candidate_actions[:effective_branching]:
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
                            "social_bonus": 0.0,
                        }
                    )
                    continue
                nxt = self.body.apply(telemetry, action)
                saturation_next = self.causal.estimate_probabilities(
                    nxt["cpu_usage"], nxt["network_latency"]
                )["Saturação"]
                relief = 80.0 * (saturation_now - saturation_next)
                anchor_after = cognitive_anchor(nxt)
                bonus = alpha_val * validated_curiosity_bonus.get(action, 0.0)
                social_bonus = social_action_bias.get(action, 0.0)
                continuation, horizon_sat, horizon_anchor, cont_trajectory = (
                    self._rollout_continuation(
                        nxt,
                        saturation_next,
                        horizon=effective_horizon,
                        discount=discount_val,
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
                gate_penalty = (
                    validated_action_penalties.get(action, 0.0) * 50.0
                    if validated_action_penalties
                    else 0.0
                )
                value = _require_finite_float(
                    utility.get(action, 0.0)
                    + relief
                    + bonus
                    + continuation
                    + social_bonus
                    - ethics["penalty"]
                    - gate_penalty,
                    field_name=f"value[{action!r}]",
                )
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
                        "social_bonus": float(social_bonus),
                    }
                )
            scored.sort(key=lambda item: item["value"], reverse=True)
            chosen = next((item for item in scored if item["value"] > -1e5), None)
            tree.append({"subgoal": primitive.name, "candidates": scored, "chosen": chosen})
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
            "social_act": social_act,
            "selected_delegation_peer": selected_delegation_peer,
            "peer_cooperation_weights": peer_cooperation_weights,
            "htn_method": htn_method_name,
            "htn_fallback": htn_fallback,
            "htn_preconditions_trace": htn_trace,
            "anchored_episodes_considered": len(eligible_episodes),
            "task_domain_id": task_domain_id,
            "schema_digest": resolved_schema_digest,
            "htn": {
                "applied_methods": list(decomposition.applied_methods),
                "skipped_methods": list(decomposition.skipped_methods),
                "max_depth": effective_depth,
                "max_branching": effective_branching,
                "max_depth_reached": decomposition.max_depth_reached,
                "recalled_receipt_count": len(recalled_tuple),
                "anchored_episodes_considered": len(eligible_episodes),
                "declarative_trace": htn_trace,
                "task_domain_id": task_domain_id,
                "schema_digest": resolved_schema_digest,
            },
        }
