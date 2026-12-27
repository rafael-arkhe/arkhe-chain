"""Contrato e agendador determinístico de Repetição Espaçada + Feynman Gate.

Define o estado de memória por item (`MemoryCardState`), o contrato do
contraexemplo mínimo executável (`FeynmanCounterexample` / `FeynmanGateResult`),
a política determinística SM-2/FSRS-lite com fila de recordação ativa
priorizada por `falso_aprovado` (`SpacedRepetitionScheduler`) e a verificação
executável contra `specs.py` (`verify_feynman_counterexample`).
"""

from __future__ import annotations

import copy
import sys
from dataclasses import asdict, dataclass
from typing import Any

from grade import input_size
from runner import BudgetExceeded, StepCounter

from specs import SPECS

CONSOLIDATION_STABILITY_THRESHOLD = 4.0
ACTIVE_RECALL_WINDOW = 3
MAX_COUNTEREXAMPLE_SIZE = 12
DEFAULT_BUDGET = 2_000
CURIOSITY_ANOMALY_TYPES = frozenset({"spec_fraca", "paradoxo_tensao"})

_TIPO_PRIORITY = {
    "paradoxo_tensao": 0,
    "spec_fraca": 1,
    "nunca_termina": 2,
    "ache_o_bug": 3,
    "baseline": 4,
}

_SAFE_BUILTINS = {
    "abs": abs,
    "all": all,
    "any": any,
    "bool": bool,
    "dict": dict,
    "enumerate": enumerate,
    "float": float,
    "int": int,
    "len": len,
    "list": list,
    "max": max,
    "min": min,
    "range": range,
    "set": set,
    "sorted": sorted,
    "str": str,
    "sum": sum,
    "tuple": tuple,
    "zip": zip,
    "None": None,
    "True": True,
    "False": False,
    "Exception": Exception,
    "IndexError": IndexError,
    "KeyError": KeyError,
    "TypeError": TypeError,
    "ValueError": ValueError,
    "ZeroDivisionError": ZeroDivisionError,
}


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


@dataclass(frozen=True)
class MemorizationCue:
    """Contrato de memory cue / chunking por classe de `erro_nomeado`."""

    error_class: str
    chunk_cue: str
    invariant: str
    minimal_counterexample: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CuriosityAnomalyPrompt:
    """Registro de hipótese/anomalia aberta em `falso_aprovado` de `spec_fraca` ou `paradoxo_tensao`."""

    item_id: str
    spec: str
    tipo: str
    erro_nomeado: str | None
    triggered_at_step: int
    falsifiable_question: str = ""
    minimal_experiment: str = ""
    resolved: bool = False

    def is_complete(self) -> bool:
        return (
            isinstance(self.falsifiable_question, str)
            and len(self.falsifiable_question.strip()) >= 10
            and "?" in self.falsifiable_question
            and isinstance(self.minimal_experiment, str)
            and len(self.minimal_experiment.strip()) >= 10
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


MEMORIZATION_CUES: dict[str, MemorizationCue] = {}


def normalize_error_class(erro_nomeado: str) -> str:
    """Extrai a classe canônica de um rótulo `erro_nomeado`."""
    return erro_nomeado.split(":", 1)[0].strip().lower()


def get_memorization_cue(erro_nomeado: str | None) -> MemorizationCue | None:
    """Retorna o `MemorizationCue` associado à classe de `erro_nomeado`, ou `None`."""
    if not erro_nomeado:
        return None
    return MEMORIZATION_CUES.get(normalize_error_class(erro_nomeado))


def validate_bank_memorization_cues(bank: list[dict[str, Any]]) -> list[str]:
    """Valida que todo `erro_nomeado` no banco possui `MemorizationCue` completo."""
    errors: list[str] = []
    for item in bank:
        erro = item.get("erro_nomeado")
        if not erro:
            continue
        cue = get_memorization_cue(erro)
        if cue is None:
            errors.append(
                f"item {item.get('item_id', '?')}: erro_nomeado sem MemorizationCue ({erro!r})"
            )
            continue
        for field_name in ("chunk_cue", "invariant", "minimal_counterexample"):
            val = getattr(cue, field_name, "")
            if not isinstance(val, str) or len(val.strip()) < 8:
                errors.append(
                    f"classe {cue.error_class!r}: campo '{field_name}' ausente ou muito curto"
                )
    return errors


class SpacedRepetitionScheduler:
    """Seletor determinístico SM-2/FSRS-lite + Recordação Ativa por `falso_aprovado`."""

    def __init__(self, bank: list[dict[str, Any]]) -> None:
        if not bank:
            raise ValueError("banco de itens vazio")
        self.bank = list(bank)
        self.items_by_id: dict[str, dict[str, Any]] = {item["item_id"]: item for item in bank}
        self.cards: dict[str, MemoryCardState] = {
            item["item_id"]: MemoryCardState(item_id=item["item_id"], spec=item["spec"])
            for item in bank
        }
        self.open_hypotheses: dict[str, CuriosityAnomalyPrompt] = {}

    def _priority_key(self, item: dict[str, Any], step: int) -> tuple[Any, ...]:
        card = self.cards[item["item_id"]]
        is_due = card.due_step <= step
        if card.last_error_kind == "falso_aprovado" and is_due:
            return (0, -card.falso_aprovado_count, card.due_step, card.stability, card.item_id)
        if is_due and (card.repetitions > 0 or card.last_error_kind is not None):
            return (1, card.due_step, card.stability, -card.difficulty, card.item_id)
        if card.repetitions == 0 and card.last_error_kind is None:
            return (2, _TIPO_PRIORITY.get(item.get("tipo", ""), 5), card.spec, card.item_id)
        return (3, card.due_step, card.stability, card.item_id)

    def select_next(self, step: int, want_correct: bool | None = None) -> dict[str, Any]:
        """Seleciona deterministicamente o próximo item a praticar no passo `step`.

        Itens com `falso_aprovado` vencidos (`due_step <= step`) têm prioridade
        máxima na fila de recordação ativa, preemptando a alternância de paridade
        e qualquer item já dominado.
        """
        urgent_falso_aprovado = [
            item
            for item in self.bank
            if self.cards[item["item_id"]].last_error_kind == "falso_aprovado"
            and self.cards[item["item_id"]].due_step <= step
        ]
        if urgent_falso_aprovado:
            return min(urgent_falso_aprovado, key=lambda it: self._priority_key(it, step))

        candidates = self.bank
        if want_correct is not None:
            filtered = [item for item in self.bank if bool(item["correto"]) is want_correct]
            if filtered:
                candidates = filtered

        return min(candidates, key=lambda it: self._priority_key(it, step))

    def record_outcome(
        self,
        item_id: str,
        step: int,
        acertou: bool,
        reject_reason: str | None = None,
        feynman_result: FeynmanGateResult | None = None,
    ) -> MemoryCardState:
        """Atualiza estabilidade, dificuldade, `due_step` e consolidação do item."""
        card = self.cards[item_id]

        if not acertou:
            if reject_reason == "falso_aprovado":
                card.falso_aprovado_count += 1
                card.last_error_kind = "falso_aprovado"
                card.stability = round(max(0.25, card.stability * 0.4), 4)
                card.difficulty = round(min(1.0, card.difficulty + 0.2), 4)
                card.interval = 1
                card.due_step = step + card.interval
            else:
                card.last_error_kind = reject_reason or "falso_rejeitado"
                card.stability = round(max(0.5, card.stability * 0.65), 4)
                card.difficulty = round(min(1.0, card.difficulty + 0.1), 4)
                card.interval = max(2, round(card.stability * 2))
                card.due_step = step + card.interval
            card.repetitions = 0
            card.feynman_passed = False
            card.consolidated = False
            return copy.copy(card)

        gate_ok = bool(feynman_result is not None and feynman_result.passed)
        if not gate_ok:
            # Fail-closed: sem contraexemplo mínimo válido no Feynman Gate,
            # a estabilidade NÃO pode ser promovida e o conceito não consolida.
            card.feynman_passed = False
            card.consolidated = False
            card.interval = max(1, min(card.interval or 1, 2))
            card.due_step = step + card.interval
            return copy.copy(card)

        card.feynman_passed = True
        card.last_error_kind = None
        card.repetitions += 1
        card.difficulty = round(max(0.1, card.difficulty - 0.05), 4)
        growth = 1.6 + (1.0 - card.difficulty) * 0.9
        card.stability = round(min(100.0, max(1.0, card.stability) * growth), 4)
        card.interval = max(2, round(card.stability * 2))
        card.due_step = step + card.interval
        card.consolidated = (
            card.stability >= CONSOLIDATION_STABILITY_THRESHOLD and card.feynman_passed
        )
        return copy.copy(card)

    def is_consolidated(self, item_id: str) -> bool:
        """Indica se o item atingiu consolidação após passar pelo Feynman Gate."""
        return self.cards[item_id].consolidated

    def get_cue_for_item(self, item_id: str) -> MemorizationCue | None:
        """Retorna o `MemorizationCue` do item, se possuir `erro_nomeado`."""
        return get_memorization_cue(self.items_by_id[item_id].get("erro_nomeado"))

    def resolve_hypothesis(
        self,
        item_id: str,
        falsifiable_question: str,
        minimal_experiment: str,
    ) -> CuriosityAnomalyPrompt:
        """Registra pergunta falsificável e experimento mínimo para encerrar anomalia aberta."""
        raise NotImplementedError("resolve_hypothesis ainda nao implementado")

    def pending_hypotheses(self) -> list[CuriosityAnomalyPrompt]:
        """Retorna hipóteses/anomalias abertas ainda não resolvidas."""
        return [
            copy.copy(prompt)
            for prompt in sorted(
                self.open_hypotheses.values(),
                key=lambda p: (p.triggered_at_step, p.item_id),
            )
            if not prompt.resolved
        ]

    def can_close_review(self, item_id: str | None = None) -> bool:
        """Verifica se a revisão pode ser encerrada sem hipóteses abertas pendentes."""
        if item_id is not None:
            prompt = self.open_hypotheses.get(item_id)
            return prompt is None or (prompt.resolved and prompt.is_complete())
        return not self.pending_hypotheses()

    def snapshot(self) -> dict[str, dict[str, Any]]:
        """Retorna retrato determinístico do estado de memória de todos os itens."""
        return {item_id: self.cards[item_id].to_dict() for item_id in sorted(self.cards)}


def _exec_with_budget(
    source: str, entry: str, args: list[Any], budget: int, filename: str
) -> tuple[str, Any]:
    """Executa função pura com orçamento determinístico de linhas executadas."""
    namespace: dict[str, Any] = {"__builtins__": _SAFE_BUILTINS}
    try:
        code = compile(source, filename, "exec")
        exec(code, namespace, namespace)  # noqa: S102
        fn = namespace[entry]
    except BaseException as exc:
        return "load_error", f"{type(exc).__name__}: {exc}"

    counter = StepCounter(budget, filename)
    call_args = copy.deepcopy(args)
    sys.settrace(counter.tracer)
    try:
        result = fn(*call_args)
    except BudgetExceeded:
        return "budget_exceeded", f"estourou o orcamento em {counter.steps} passos"
    except Exception as exc:
        return "error", f"{type(exc).__name__}: {exc}"
    finally:
        sys.settrace(None)
    return "ok", result


def verify_feynman_counterexample(
    item: dict[str, Any],
    feynman: dict[str, Any] | FeynmanCounterexample | None,
    spec_by_id: dict[str, dict[str, Any]] | None = None,
) -> FeynmanGateResult:
    """Valida contraexemplo mínimo executável do Feynman Gate contra `specs.py`."""
    if feynman is None:
        return FeynmanGateResult(passed=False, reason="contraexemplo_ausente")

    payload = feynman.to_dict() if isinstance(feynman, FeynmanCounterexample) else feynman
    if not isinstance(payload, dict):
        return FeynmanGateResult(passed=False, reason="contraexemplo_malformado")

    invariant = payload.get("invariant_violated")
    if not isinstance(invariant, str) or len(invariant.strip()) < 8:
        return FeynmanGateResult(passed=False, reason="explicacao_invariante_ausente")

    args = payload.get("args")
    if not isinstance(args, (list, tuple)):
        return FeynmanGateResult(passed=False, reason="args_invalidos")
    args_list = list(args)
    if input_size(args_list) > MAX_COUNTEREXAMPLE_SIZE:
        return FeynmanGateResult(passed=False, reason="contraexemplo_muito_grande")

    catalog = spec_by_id if spec_by_id is not None else {s["id"]: s for s in SPECS}
    spec = catalog.get(item.get("spec", ""))
    if spec is None:
        return FeynmanGateResult(passed=False, reason="spec_desconhecida")

    budget = int(item.get("budget") or DEFAULT_BUDGET)
    spec_status, spec_out = _exec_with_budget(
        spec["source"], spec["entry"], args_list, budget, f"<spec:{spec['id']}>"
    )
    if spec_status != "ok":
        return FeynmanGateResult(
            passed=False, reason=f"spec_falhou:{spec_status}", observed=spec_out
        )

    if "expected" in payload and payload["expected"] is not None:
        claimed = payload["expected"]
        if claimed != spec_out or type(claimed) is not type(spec_out):
            return FeynmanGateResult(
                passed=False,
                reason="expected_diverge_da_spec",
                expected=spec_out,
                observed=claimed,
            )

    cand_status, cand_out = _exec_with_budget(
        item["source"], spec["entry"], args_list, budget, f"<cand:{item.get('item_id', 'x')}>"
    )

    if not item.get("correto", False):
        if cand_status != "ok":
            return FeynmanGateResult(
                passed=True,
                reason="contraexemplo_valido",
                expected=spec_out,
                observed=cand_out,
            )
        if cand_out != spec_out or type(cand_out) is not type(spec_out):
            return FeynmanGateResult(
                passed=True,
                reason="contraexemplo_valido",
                expected=spec_out,
                observed=cand_out,
            )
        return FeynmanGateResult(
            passed=False,
            reason="contraexemplo_nao_refuta_candidato",
            expected=spec_out,
            observed=cand_out,
        )

    if cand_status == "ok" and cand_out == spec_out and type(cand_out) is type(spec_out):
        return FeynmanGateResult(
            passed=True,
            reason="testemunha_invariante_valida",
            expected=spec_out,
            observed=cand_out,
        )
    return FeynmanGateResult(
        passed=False,
        reason="testemunha_baseline_falhou",
        expected=spec_out,
        observed=cand_out,
    )
