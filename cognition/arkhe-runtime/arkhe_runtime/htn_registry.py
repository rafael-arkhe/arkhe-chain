"""Modelos de domínio HTN, normalização de registros episódicos e registro `HTNRegistry`.

Define os tipos públicos de decomposição hierárquica (`HTNState`, `EpisodicRecordView`,
`HTNPrecondition`, `HTNMethod`, `HTNPrimitiveTask`, `HTNDecompositionResult`), o registro
`HTNRegistry` e os construtores de catálogo padrão consumidos por `arkhe_runtime.hierarchy`.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from arkhe_runtime.episodic_memory import AnchoredReceipt
from arkhe_runtime.wormgraph_client import (
    AnchoredEpisode,
    _require_finite_float,
    is_valid_onchain_finality,
)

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
        if record.reward is not None:
            _require_finite_float(record.reward, field_name="reward")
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
        is_finalized = is_valid_onchain_finality(record.tx_hash, record.mmr_root)
        validated_reward = (
            None
            if record.reward is None
            else _require_finite_float(record.reward, field_name="reward")
        )
        parents = (record.parent_hash,) if record.parent_hash else ()
        return EpisodicRecordView(
            record_hash=record.receipt_hash,
            action=record.action,
            goal=record.goal,
            anchor_state=None,
            outcome=record.outcome or "APPROVED",
            reward=validated_reward,
            sequence=int(record.sequence),
            causal_parents=parents,
            is_onchain_finalized=is_finalized,
            gate_rejection_reason=record.gate_rejection_reason,
        )
    if isinstance(record, Mapping):
        evm_tx = record.get("evm_tx_hash") or record.get("tx_hash")
        mmr_root = record.get("mmr_root")
        explicit_final = record.get("finalized_onchain")
        is_finalized = is_valid_onchain_finality(
            evm_tx,
            mmr_root,
            finalized_onchain=True if explicit_final is None else bool(explicit_final),
        )
        raw_parents = record.get("causal_parents") or ()
        if not raw_parents and record.get("parent_hash"):
            raw_parents = (record["parent_hash"],)
        raw_reward = record.get("reward")
        validated_reward = (
            None if raw_reward is None else _require_finite_float(raw_reward, field_name="reward")
        )
        return EpisodicRecordView(
            record_hash=str(record.get("record_hash") or record.get("receipt_hash") or ""),
            action=None if record.get("action") is None else str(record["action"]),
            goal=None if record.get("goal") is None else str(record["goal"]),
            anchor_state=None
            if record.get("anchor_state") is None
            else str(record["anchor_state"]),
            outcome=str(record.get("outcome") or "APPROVED"),
            reward=validated_reward,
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
    explicit_final = getattr(record, "finalized_onchain", None)
    is_finalized = (
        bool(is_finalized_attr)
        if is_finalized_attr is not None
        else is_valid_onchain_finality(
            evm_tx,
            mmr_root,
            finalized_onchain=True if explicit_final is None else bool(explicit_final),
        )
    )
    raw_parents = getattr(record, "causal_parents", ()) or ()
    raw_reward = getattr(record, "reward", None)
    validated_reward = (
        None if raw_reward is None else _require_finite_float(raw_reward, field_name="reward")
    )
    return EpisodicRecordView(
        record_hash=str(
            getattr(record, "record_hash", None) or getattr(record, "receipt_hash", None) or ""
        ),
        action=getattr(record, "action", None),
        goal=getattr(record, "goal", None),
        anchor_state=getattr(record, "anchor_state", None),
        outcome=str(getattr(record, "outcome", None) or "APPROVED"),
        reward=validated_reward,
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
    "_default_htn_methods",
    "build_default_htn_registry",
    "normalize_episodic_record",
]
