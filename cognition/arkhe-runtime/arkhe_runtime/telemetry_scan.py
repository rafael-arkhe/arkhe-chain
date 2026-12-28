"""Contrato e varredura iterativa acotada de telemetria para o `arkhe-runtime`.

Fonte única de verdade (SSOT) para inspeção fail-closed de dicionários de
telemetria aninhados, garantindo paridade de vetores com
`walk_json_strings_bounded` em `rafael-arkhe/arkhe#1042` (`arkhe-agi`).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

MAX_TELEMETRY_DEPTH: int = 16
MAX_TELEMETRY_NODES: int = 256

__all__ = [
    "MAX_TELEMETRY_DEPTH",
    "MAX_TELEMETRY_NODES",
    "BoundedTelemetryScan",
    "scan_telemetry_strings_bounded",
]


@dataclass(frozen=True, slots=True)
class BoundedTelemetryScan:
    """Contrato fechado (F0.1/F0.2) do resultado de varredura acotada de telemetria.

    Atributos:
        normalized_strings: Tupla ordenada de strings normalizadas via
            `normalize_adversarial_unicode` coletadas durante o DFS iterativo.
        overflowed: `True` quando a travessia excedeu `max_depth` ou `max_nodes`
            (ou recebeu raiz inválida), exigindo tratamento fail-closed.
        strict_ascii: `True` somente se todas as chaves/valores textuais
            visitados contêm estritamente ASCII imprimível (`0x20..=0x7E`).
        visited_nodes: Quantidade de nós efetivamente visitados (`<= max_nodes`).
        normalized_items: Tupla opcional de pares `(chave_normalizada | None,
            valor_normalizado)` preservando contexto estrutural de chaves.
    """

    normalized_strings: tuple[str, ...]
    overflowed: bool
    strict_ascii: bool
    visited_nodes: int
    normalized_items: tuple[tuple[str | None, str], ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.overflowed, bool):
            raise ValueError("FAIL_CLOSED: 'overflowed' deve ser bool.")
        if not isinstance(self.strict_ascii, bool):
            raise ValueError("FAIL_CLOSED: 'strict_ascii' deve ser bool.")
        if isinstance(self.visited_nodes, bool) or not isinstance(self.visited_nodes, int):
            raise ValueError("FAIL_CLOSED: 'visited_nodes' deve ser int não negativo.")
        if self.visited_nodes < 0:
            raise ValueError("FAIL_CLOSED: 'visited_nodes' não pode ser negativo.")


def scan_telemetry_strings_bounded(
    telemetry: Mapping[str, Any] | None,
    *,
    max_depth: int = MAX_TELEMETRY_DEPTH,
    max_nodes: int = MAX_TELEMETRY_NODES,
) -> BoundedTelemetryScan:
    """Percorre iterativamente `telemetry` com limites estritos de profundidade e nós.

    Args:
        telemetry: Mapeamento arbitrário de telemetria ou `None`.
        max_depth: Profundidade máxima permitida na pilha DFS (padrão `16`).
        max_nodes: Número máximo de nós visitados (padrão `256`).

    Returns:
        `BoundedTelemetryScan` imutável com strings normalizadas e sinalizadores
        fail-closed (`overflowed` e `strict_ascii`).
    """
    raise NotImplementedError(
        "Contrato de interface definido no Commit 1; implementação será conectada no Commit 2."
    )
