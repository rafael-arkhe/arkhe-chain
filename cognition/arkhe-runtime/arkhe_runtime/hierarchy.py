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
from arkhe_runtime.planning import LEGAL_ACTIONS, PlanningCore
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
    task_domain_id: str | None = None
    task_schema_digest: str | None = None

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
class EpisodicRecordView:
    """Visão de leitura unificada para `AnchoredEpisode`, `AnchoredReceipt` e dicionários."""

    record_hash: str
    action: str | None = None
    goal: str | None = None
    anchor_state: str | None = None
    outcome: str = "APPROVED"
    reward: float | None = None
    sequence: int = 0
    causal_parents: tuple[str, ...] = ()
    is_onchain_finalized: bool = False
    gate_rejection_reason: str | None = None


def normalize_episodic_record(record: Any) -> EpisodicRecordView:
    """Normaliza `AnchoredEpisode`, `AnchoredReceipt` ou `Mapping` em `EpisodicRecordView`."""
    if isinstance(record, EpisodicRecordView):
        return record
    if isinstance(record, AnchoredEpisode):
        return EpisodicRecordView(
            record_hash=record.record_hash,
            action=record.action,
            goal=record.goal,
            anchor_state=record.anchor_state,
            outcome=record.outcome or "APPROVED",
            reward=None,
            sequence=int(record.mmr_leaf_count or 0),
            causal_parents=record.causal_parents,
            is_onchain_finalized=record.is_onchain_finalized,
        )
    if isinstance(record, AnchoredReceipt):
        is_finalized = bool(
            record.tx_hash
            and record.tx_hash.startswith("0x")
            and len(record.tx_hash) == 66
            and record.mmr_root
        )
        parents = (record.parent_hash,) if record.parent_hash else ()
        return EpisodicRecordView(
            record_hash=record.receipt_hash,
            action=record.action,
            goal=record.goal,
            anchor_state=None,
            outcome=record.outcome or "APPROVED",
            reward=record.reward,
            sequence=int(record.sequence),
            causal_parents=parents,
            is_onchain_finalized=is_finalized,
            gate_rejection_reason=record.gate_rejection_reason,
        )
    if isinstance(record, Mapping):
        evm_tx = record.get("evm_tx_hash") or record.get("tx_hash")
        mmr_root = record.get("mmr_root")
        explicit_final = record.get("finalized_onchain")
        is_finalized = bool(
            (True if explicit_final is None else explicit_final)
            and evm_tx
            and str(evm_tx).startswith("0x")
            and len(str(evm_tx)) == 66
            and mmr_root
        )
        raw_parents = record.get("causal_parents") or ()
        if not raw_parents and record.get("parent_hash"):
            raw_parents = (record["parent_hash"],)
        raw_reward = record.get("reward")
        return EpisodicRecordView(
            record_hash=str(record.get("record_hash") or record.get("receipt_hash") or ""),
            action=None if record.get("action") is None else str(record["action"]),
            goal=None if record.get("goal") is None else str(record["goal"]),
            anchor_state=None
            if record.get("anchor_state") is None
            else str(record["anchor_state"]),
            outcome=str(record.get("outcome") or "APPROVED"),
            reward=None if raw_reward is None else float(raw_reward),
            sequence=int(record.get("sequence") or record.get("mmr_leaf_count") or 0),
            causal_parents=tuple(str(p) for p in raw_parents),
            is_onchain_finalized=is_finalized,
            gate_rejection_reason=(
                None
                if record.get("gate_rejection_reason") is None
                else str(record["gate_rejection_reason"])
            ),
        )
    evm_tx = getattr(record, "evm_tx_hash", None) or getattr(record, "tx_hash", None)
    mmr_root = getattr(record, "mmr_root", None)
    is_finalized_attr = getattr(record, "is_onchain_finalized", None)
    is_finalized = (
        bool(is_finalized_attr)
        if is_finalized_attr is not None
        else bool(evm_tx and str(evm_tx).startswith("0x") and len(str(evm_tx)) == 66 and mmr_root)
    )
    raw_parents = getattr(record, "causal_parents", ()) or ()
    raw_reward = getattr(record, "reward", None)
    return EpisodicRecordView(
        record_hash=str(
            getattr(record, "record_hash", None) or getattr(record, "receipt_hash", None) or ""
        ),
        action=getattr(record, "action", None),
        goal=getattr(record, "goal", None),
        anchor_state=getattr(record, "anchor_state", None),
        outcome=str(getattr(record, "outcome", None) or "APPROVED"),
        reward=None if raw_reward is None else float(raw_reward),
        sequence=int(
            getattr(record, "sequence", None) or getattr(record, "mmr_leaf_count", None) or 0
        ),
        causal_parents=tuple(str(p) for p in raw_parents),
        is_onchain_finalized=is_finalized,
        gate_rejection_reason=getattr(record, "gate_rejection_reason", None),
    )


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
    predicate: Callable[[dict[str, Any], list[Any]], bool] | None = None

    def evaluate(
        self,
        context: dict[str, Any],
        episodes: Sequence[AnchoredEpisode | AnchoredReceipt | Mapping[str, Any]],
        *,
        force_onchain_finality: bool = True,
    ) -> tuple[bool, str]:
        must_be_final = bool(self.require_onchain_finality or force_onchain_finality)
        paired = [(ep, normalize_episodic_record(ep)) for ep in episodes]
        eligible_pairs = (
            [(orig, view) for orig, view in paired if view.is_onchain_finalized]
            if must_be_final
            else paired
        )
        eligible_views = [view for _, view in eligible_pairs]
        eligible_originals = [orig for orig, _ in eligible_pairs]

        if self.required_anchor is not None and context.get("anchor") != self.required_anchor:
            return False, f"anchor_mismatch:{context.get('anchor')}!={self.required_anchor}"
        if len(eligible_views) < self.min_anchored_episodes:
            return (
                False,
                f"insufficient_finalized_episodes:{len(eligible_views)}<{self.min_anchored_episodes}",
            )
        if self.required_prior_action is not None:
            if not any(ep.action == self.required_prior_action for ep in eligible_views):
                return False, f"missing_prior_action:{self.required_prior_action}"
        if self.forbidden_recent_action is not None:
            if eligible_views and eligible_views[0].action == self.forbidden_recent_action:
                return False, f"forbidden_recent_action:{self.forbidden_recent_action}"
        if self.required_causal_parent is not None:
            if not any(
                ep.record_hash == self.required_causal_parent
                or self.required_causal_parent in ep.causal_parents
                for ep in eligible_views
            ):
                return False, f"missing_causal_parent:{self.required_causal_parent}"
        if self.predicate is not None:
            try:
                if not bool(self.predicate(context, eligible_originals)):
                    return False, f"predicate_false:{self.name}"
            except Exception as exc:
                return False, f"predicate_error:{exc}"
        return True, "ok"


@dataclass(frozen=True)
class HTNMethod:
    """Método HTN canônico que decompõe uma tarefa composta em subtarefas ordenadas.

    Suporta tanto o protocolo funcional (`task` + `precondition`) quanto o protocolo
    declarativo ancorado (`goal` + `anchor` + `preconditions`).
    """

    name: str
    subtasks: tuple[str, ...]
    task: str | None = None
    goal: str | None = None
    anchor: str | None = None
    precondition: Callable[[HTNState], bool] | None = None
    preconditions: tuple[HTNPrecondition, ...] = ()
    priority: int = 0

    def __post_init__(self) -> None:
        resolved_task = self.task or self.goal
        resolved_goal = self.goal or self.task
        if not resolved_task:
            raise ValueError("HTNMethod requer 'task' ou 'goal'")
        object.__setattr__(self, "task", resolved_task)
        object.__setattr__(self, "goal", resolved_goal)
        if self.precondition is None and not self.preconditions:
            object.__setattr__(self, "precondition", lambda _state: True)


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
        key = method.task or method.goal or ""
        bucket = self._methods.setdefault(key, [])
        bucket.append(method)
        bucket.sort(key=lambda item: item.priority, reverse=True)

    def register_primitive(self, task: HTNPrimitiveTask) -> None:
        self._primitives[task.name] = task

    def get_primitive(self, name: str) -> HTNPrimitiveTask | None:
        return self._primitives.get(name)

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
                if method.precondition is None or method.precondition(state):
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
                entry["rewards"].append(float(view.reward))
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
            discount=discount,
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
        social_action_bias = raw_social_bias if isinstance(raw_social_bias, Mapping) else {}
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
                bonus = alpha * curiosity_bonus.get(action, 0.0)
                social_bonus = float(social_action_bias.get(action, 0.0))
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
                gate_penalty = (
                    float(action_penalties.get(action, 0.0)) * 50.0 if action_penalties else 0.0
                )
                value = (
                    utility.get(action, 0.0)
                    + relief
                    + bonus
                    + continuation
                    + social_bonus
                    - ethics["penalty"]
                    - gate_penalty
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
