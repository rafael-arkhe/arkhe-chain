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
        raise NotImplementedError

    def has_recalled_action(self, action: str) -> bool:
        raise NotImplementedError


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
    raise NotImplementedError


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
        raise NotImplementedError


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
        raise NotImplementedError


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
        raise NotImplementedError

    def register_primitive(self, task: HTNPrimitiveTask) -> None:
        raise NotImplementedError

    def get_primitive(self, name: str) -> HTNPrimitiveTask | None:
        raise NotImplementedError

    def decompose(
        self,
        root_task: str,
        state: HTNState,
        *,
        max_depth: int = DEFAULT_MAX_HTN_DEPTH,
        max_branching: int = DEFAULT_MAX_HTN_BRANCHING,
    ) -> HTNDecompositionResult:
        """Decompõe `root_task` com recursão limitada (`max_depth`) e ramificação limitada (`max_branching`)."""
        raise NotImplementedError


def build_default_htn_registry() -> HTNRegistry:
    """Constrói o registro HTN padrão com decomposição em múltiplos níveis e pré-condições."""
    raise NotImplementedError


def _default_htn_methods() -> tuple[HTNMethod, ...]:
    """Biblioteca padrão de métodos HTN condicionados a memória episódica ancorada."""
    raise NotImplementedError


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
