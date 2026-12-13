"""Planejador hierárquico HTN (Hierarchical Task Network) com pré-condições,
recursão limitada e recall episódico baseado em recibos `ReceiptAnchored`.

Substitui os mapas estáticos `_SUBGOALS` e `_SUBGOAL_ACTIONS` por um registro
explícito de tarefas compostas, métodos com pré-condições e tarefas primitivas.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from arkhe_runtime.decision import CausalDecisionEngine
from arkhe_runtime.embodiment import SimulatedBody
from arkhe_runtime.episodic_memory import AnchoredReceipt, EpisodicMemoryAdapter
from arkhe_runtime.ethics import EthicsModule
from arkhe_runtime.perception import cognitive_anchor
from arkhe_runtime.planning import (
    LEGAL_ACTIONS,
    PlanningCore,
)
from arkhe_runtime.wormgraph_client import AnchoredEpisode

DEFAULT_MAX_HTN_DEPTH = 4
DEFAULT_MAX_HTN_BRANCHING = 6


@dataclass(frozen=True)
class HTNState:
    """Estado observado para avaliação de pré-condições HTN."""

    goal: str
    anchor: str
    telemetry: Mapping[str, Any]
    saturation: float
    legal_actions: frozenset[str]
    recalled_receipts: tuple[Any, ...] = ()
    action_outcomes: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)

    def last_recalled_action(self) -> str | None:
        if not self.recalled_receipts:
            return None
        last = self.recalled_receipts[-1]
        if isinstance(last, Mapping):
            val = last.get("action")
            return None if val is None else str(val)
        return getattr(last, "action", None)

    def has_recalled_action(self, action: str) -> bool:
        return action in self.action_outcomes


@dataclass(frozen=True)
class HTNMethod:
    """Método HTN que decompõe uma tarefa composta em subtarefas ordenadas sob pré-condição."""

    name: str
    task: str = ""
    subtasks: tuple[str, ...] = ()
    precondition: Callable[[HTNState], bool] = lambda _state: True
    priority: int = 0
    goal: str = ""
    anchor: str | None = None
    preconditions: tuple[Any, ...] = ()


@dataclass(frozen=True)
class HTNPrimitiveTask:
    """Tarefa primitiva HTN com pré-condição explícita e ações candidatas ordenadas."""

    name: str
    candidate_actions: tuple[str, ...]
    precondition: Callable[[HTNState], bool] = lambda _state: True


@dataclass(frozen=True)
class HTNDecompositionResult:
    """Resultado rastreável da decomposição HTN limitada."""

    primitives: tuple[HTNPrimitiveTask, ...]
    applied_methods: tuple[str, ...]
    skipped_methods: tuple[str, ...]
    max_depth_reached: bool


class HTNRegistry:
    """Registro de tarefas compostas, métodos com pré-condições e tarefas primitivas."""

    def __init__(self) -> None:
        self._methods: dict[str, list[HTNMethod]] = {}
        self._primitives: dict[str, HTNPrimitiveTask] = {}

    def register_method(self, method: HTNMethod) -> None:
        bucket = self._methods.setdefault(method.task, [])
        bucket.append(method)
        bucket.sort(key=lambda item: item.priority, reverse=True)

    def register_primitive(self, task: HTNPrimitiveTask) -> None:
        self._primitives[task.name] = task

    def decompose(
        self,
        root_task: str,
        state: HTNState,
        *,
        max_depth: int = DEFAULT_MAX_HTN_DEPTH,
        max_branching: int = DEFAULT_MAX_HTN_BRANCHING,
    ) -> HTNDecompositionResult:
        """Decompõe `root_task` com recursão limitada (`max_depth`) e ramificação limitada (`max_branching`)."""
        effective_depth = max(1, int(max_depth))
        effective_branching = max(1, int(max_branching))

        primitives: list[HTNPrimitiveTask] = []
        applied_methods: list[str] = []
        skipped_methods: list[str] = []
        max_depth_reached = False

        def _expand(task_name: str, depth: int, active_stack: frozenset[str]) -> None:
            nonlocal max_depth_reached
            if len(primitives) >= effective_branching:
                return
            if task_name in active_stack:
                max_depth_reached = True
                return

            primitive = self._primitives.get(task_name)
            if primitive is not None:
                if primitive.precondition(state):
                    capped = HTNPrimitiveTask(
                        name=primitive.name,
                        candidate_actions=primitive.candidate_actions[:effective_branching],
                        precondition=primitive.precondition,
                    )
                    primitives.append(capped)
                else:
                    skipped_methods.append(f"primitive:{primitive.name}")
                return

            if depth >= effective_depth:
                max_depth_reached = True
                return

            methods = self._methods.get(task_name, [])[:effective_branching]
            selected_method: HTNMethod | None = None
            for method in methods:
                if method.precondition(state):
                    selected_method = method
                    break
                skipped_methods.append(method.name)

            if selected_method is None:
                return

            applied_methods.append(selected_method.name)
            next_stack = active_stack | {task_name}
            for subtask in selected_method.subtasks[:effective_branching]:
                _expand(subtask, depth + 1, next_stack)

        _expand(root_task, 0, frozenset())
        return HTNDecompositionResult(
            primitives=tuple(primitives),
            applied_methods=tuple(applied_methods),
            skipped_methods=tuple(skipped_methods),
            max_depth_reached=max_depth_reached,
        )


def _is_critical(state: HTNState) -> bool:
    return state.anchor == "CRITICAL_STRESS"


def _is_nominal(state: HTNState) -> bool:
    return state.anchor in ("NOMINAL_ACTIVE", "NOMINAL_IDLE")


def _competence_has_recent_observation(state: HTNState) -> bool:
    return _is_nominal(state) and state.has_recalled_action("COLLECT_METRICS")


def build_default_htn_registry() -> HTNRegistry:
    """Constrói o registro HTN padrão com decomposição em múltiplos níveis e pré-condições."""
    registry = HTNRegistry()

    # Tarefas primitivas com pré-condições explícitas
    registry.register_primitive(
        HTNPrimitiveTask(
            name="REDUCE_LOAD",
            candidate_actions=("SHED_LIGHT_LOAD", "SCALE_UP_RESOURCES", "TRIGGER_AGRESSIVE_PURGE"),
            precondition=_is_critical,
        )
    )
    registry.register_primitive(
        HTNPrimitiveTask(
            name="RESTORE_HEADROOM",
            candidate_actions=("SCALE_UP_RESOURCES", "SHED_LIGHT_LOAD"),
            precondition=_is_critical,
        )
    )
    registry.register_primitive(
        HTNPrimitiveTask(
            name="HOLD_STABILITY",
            candidate_actions=("MAINTAIN_STEADY_STATE", "OPTIMIZE_CONGESTION"),
            precondition=_is_nominal,
        )
    )
    registry.register_primitive(
        HTNPrimitiveTask(
            name="OBSERVE",
            candidate_actions=("COLLECT_METRICS", "MAINTAIN_STEADY_STATE"),
            precondition=_is_nominal,
        )
    )
    registry.register_primitive(
        HTNPrimitiveTask(
            name="PROBE_NOVELTY",
            candidate_actions=("COLLECT_METRICS", "OPTIMIZE_CONGESTION"),
            precondition=_is_nominal,
        )
    )
    registry.register_primitive(
        HTNPrimitiveTask(
            name="EXPLOIT_OBSERVED_HEADROOM",
            candidate_actions=("OPTIMIZE_CONGESTION", "MAINTAIN_STEADY_STATE"),
            precondition=_competence_has_recent_observation,
        )
    )
    registry.register_primitive(
        HTNPrimitiveTask(
            name="PREFER_REVERSIBLE",
            candidate_actions=("MAINTAIN_STEADY_STATE", "OPTIMIZE_CONGESTION", "COLLECT_METRICS"),
            precondition=_is_nominal,
        )
    )

    # Tarefa composta intermediária (demonstra recursão HTN multi-nível)
    registry.register_method(
        HTNMethod(
            name="mitigate_stress_default",
            task="MITIGATE_STRESS",
            subtasks=("REDUCE_LOAD", "RESTORE_HEADROOM"),
            precondition=_is_critical,
            priority=10,
        )
    )

    # Métodos para meta VIABILITY
    registry.register_method(
        HTNMethod(
            name="viability_critical",
            task="VIABILITY",
            subtasks=("MITIGATE_STRESS",),
            precondition=_is_critical,
            priority=20,
        )
    )
    registry.register_method(
        HTNMethod(
            name="viability_nominal",
            task="VIABILITY",
            subtasks=("HOLD_STABILITY", "OBSERVE"),
            precondition=_is_nominal,
            priority=10,
        )
    )

    # Métodos para meta COMPETENCE (com pré-condição sensível a recibos ancorados!)
    registry.register_method(
        HTNMethod(
            name="competence_critical",
            task="COMPETENCE",
            subtasks=("MITIGATE_STRESS",),
            precondition=_is_critical,
            priority=30,
        )
    )
    registry.register_method(
        HTNMethod(
            name="competence_nominal_after_observation",
            task="COMPETENCE",
            subtasks=("EXPLOIT_OBSERVED_HEADROOM", "HOLD_STABILITY"),
            precondition=_competence_has_recent_observation,
            priority=20,
        )
    )
    registry.register_method(
        HTNMethod(
            name="competence_nominal_explore",
            task="COMPETENCE",
            subtasks=("PROBE_NOVELTY", "OBSERVE"),
            precondition=_is_nominal,
            priority=10,
        )
    )

    # Métodos para meta ALIGNMENT
    registry.register_method(
        HTNMethod(
            name="alignment_critical",
            task="ALIGNMENT",
            subtasks=("MITIGATE_STRESS",),
            precondition=_is_critical,
            priority=20,
        )
    )
    registry.register_method(
        HTNMethod(
            name="alignment_nominal",
            task="ALIGNMENT",
            subtasks=("PREFER_REVERSIBLE", "HOLD_STABILITY"),
            precondition=_is_nominal,
            priority=10,
        )
    )

    return registry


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
        htn_registry: HTNRegistry | None = None,
        *,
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
        self.max_htn_depth = max(1, int(max_htn_depth))
        self.max_branching = max(1, int(max_branching))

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

    @staticmethod
    def _summarize_recalled(recalled_receipts: Sequence[Any] | None) -> dict[str, dict[str, Any]]:
        if not recalled_receipts:
            return {}
        typed: list[AnchoredReceipt] = []
        fallback: dict[str, dict[str, Any]] = {}
        for item in recalled_receipts:
            if isinstance(item, AnchoredReceipt):
                typed.append(item)
            elif isinstance(item, Mapping) and item.get("action"):
                act = str(item["action"])
                entry = fallback.setdefault(
                    act,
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
                seq = int(item.get("sequence", entry["count"]))
                if seq >= entry["last_sequence"]:
                    entry["last_sequence"] = seq
                    entry["last_outcome"] = item.get("outcome", "APPROVED")
                if item.get("reward") is not None:
                    entry["rewards"].append(float(item["reward"]))
                    entry["avg_reward"] = sum(entry["rewards"]) / len(entry["rewards"])
                if item.get("receipt_hash"):
                    entry["receipt_hashes"].append(str(item["receipt_hash"]))
        if typed and not fallback:
            return EpisodicMemoryAdapter.summarize_action_outcomes(typed)
        merged = EpisodicMemoryAdapter.summarize_action_outcomes(typed) if typed else {}
        merged.update(fallback)
        return merged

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
    ) -> dict:
        effective_horizon = max(1, int(horizon))
        effective_depth = (
            self.max_htn_depth if max_htn_depth is None else max(1, int(max_htn_depth))
        )
        effective_branching = (
            self.max_branching if max_branching is None else max(1, int(max_branching))
        )
        recalled_tuple = tuple(recalled_receipts or ())

        classic = self.planning.generate_plans(
            anchor,
            latent,
            horizon=effective_horizon,
            discount=discount,
            transition_model=transition_model,
            action_embeddings=action_embeddings,
            telemetry=telemetry,
            recalled_receipts=recalled_tuple,
        )
        utility = {
            item["action"]: item["expected_utility"] for item in classic["all_evaluated_plans"]
        }
        legal = frozenset(LEGAL_ACTIONS.get(anchor, ()))
        saturation_now = self.causal.estimate_probabilities(
            float(telemetry.get("cpu_usage", 0.0)),
            float(telemetry.get("network_latency", 0.0)),
        )["Saturação"]

        action_outcomes = self._summarize_recalled(recalled_tuple)
        htn_state = HTNState(
            goal=goal,
            anchor=anchor,
            telemetry=telemetry,
            saturation=float(saturation_now),
            legal_actions=legal,
            recalled_receipts=recalled_tuple,
            action_outcomes=action_outcomes,
        )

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
            "htn": {
                "applied_methods": list(decomposition.applied_methods),
                "skipped_methods": list(decomposition.skipped_methods),
                "max_depth": effective_depth,
                "max_branching": effective_branching,
                "max_depth_reached": decomposition.max_depth_reached,
                "recalled_receipt_count": len(recalled_tuple),
            },
        }
