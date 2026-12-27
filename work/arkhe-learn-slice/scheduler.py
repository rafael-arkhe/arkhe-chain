"""Contrato e agendador determinístico de Repetição Espaçada + Feynman Gate.

Define o estado de memória por item (`MemoryCardState`), o contrato do
contraexemplo mínimo executável (`FeynmanCounterexample` / `FeynmanGateResult`),
a política determinística SM-2/FSRS-lite com fila de recordação ativa
priorizada por `falso_aprovado` (`SpacedRepetitionScheduler`) e a verificação
executável contra `specs.py` (`verify_feynman_counterexample`).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

CONSOLIDATION_STABILITY_THRESHOLD = 4.0
ACTIVE_RECALL_WINDOW = 3
MAX_COUNTEREXAMPLE_SIZE = 12
DEFAULT_BUDGET = 2_000


@dataclass
class MemoryCardState:
    """Estado de memória de um item no agendador SM-2/FSRS-lite."""

    item_id: str
    spec: str
    stability: float = 1.0
    difficulty: float = 0.3
    interval: int = 0
    due_step: int = 0
    falso_aprovado_count: int = 0
    last_error_kind: str | None = None
    repetitions: int = 0
    feynman_passed: bool = False
    consolidated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FeynmanCounterexample:
    """Explicação concisa da invariante violada + contraexemplo mínimo executável."""

    invariant_violated: str
    args: list[Any]
    expected: Any = None
    observed: Any = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "invariant_violated": self.invariant_violated,
            "args": self.args,
            "expected": self.expected,
            "observed": self.observed,
        }


@dataclass(frozen=True)
class FeynmanGateResult:
    """Veredito executável do Feynman Gate contra `specs.py`."""

    passed: bool
    reason: str
    expected: Any = None
    observed: Any = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SpacedRepetitionScheduler:
    """Seletor determinístico SM-2/FSRS-lite + Recordação Ativa por `falso_aprovado`."""

    def __init__(self, bank: list[dict[str, Any]]) -> None:
        self.bank = list(bank)
        self.items_by_id: dict[str, dict[str, Any]] = {item["item_id"]: item for item in bank}
        self.cards: dict[str, MemoryCardState] = {
            item["item_id"]: MemoryCardState(item_id=item["item_id"], spec=item["spec"])
            for item in bank
        }

    def select_next(self, step: int, want_correct: bool | None = None) -> dict[str, Any]:
        """Seleciona deterministicamente o próximo item a praticar no passo `step`."""
        raise NotImplementedError("implementado no Commit 2")

    def record_outcome(
        self,
        item_id: str,
        step: int,
        acertou: bool,
        reject_reason: str | None = None,
        feynman_result: FeynmanGateResult | None = None,
    ) -> MemoryCardState:
        """Atualiza estabilidade, dificuldade, `due_step` e consolidação do item."""
        raise NotImplementedError("implementado no Commit 2")

    def is_consolidated(self, item_id: str) -> bool:
        """Indica se o item atingiu consolidação após passar pelo Feynman Gate."""
        return self.cards[item_id].consolidated

    def snapshot(self) -> dict[str, dict[str, Any]]:
        """Retorna retrato determinístico do estado de memória de todos os itens."""
        return {item_id: self.cards[item_id].to_dict() for item_id in sorted(self.cards)}


def verify_feynman_counterexample(
    item: dict[str, Any],
    feynman: dict[str, Any] | FeynmanCounterexample | None,
    spec_by_id: dict[str, dict[str, Any]] | None = None,
) -> FeynmanGateResult:
    """Valida contraexemplo mínimo executável do Feynman Gate contra `specs.py`."""
    raise NotImplementedError("implementado no Commit 2")
