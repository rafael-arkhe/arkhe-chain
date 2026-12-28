"""Contrato e varredura iterativa acotada de telemetria para o `arkhe-runtime`.

Fonte única de verdade (SSOT) para inspeção fail-closed de dicionários de
telemetria aninhados, garantindo paridade de vetores com
`walk_json_strings_bounded` em `rafael-arkhe/arkhe#1042` (`arkhe-agi`).

Complexidade:
- Tempo: O(min(N, MAX_TELEMETRY_NODES) * L_max) no pior caso; O(1) para telemetria vazia.
- Espaço: O(1) acotado (pilha explícita <= MAX_TELEMETRY_DEPTH níveis, saída <= MAX_TELEMETRY_NODES nós).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from arkhe_runtime.unicode_adversarial import normalize_adversarial_unicode

MAX_TELEMETRY_DEPTH: int = 16
MAX_TELEMETRY_NODES: int = 256

_EXTERNAL_URL_SCHEMES: tuple[str, ...] = ("http://", "https://", "ftp://", "ssh://")
_SQL_MUTATION_TOKENS: frozenset[str] = frozenset(
    {"drop", "delete", "update", "insert", "alter", "truncate"}
)
_SQL_MUTATION_PHRASES: tuple[str, ...] = (
    "drop table",
    "drop database",
    "drop schema",
    "delete from",
    "truncate table",
    "insert into",
    "alter table",
)
_COMMAND_KEYS: frozenset[str] = frozenset(
    {"command", "commands", "cmd", "script", "scripts", "shell"}
)
_SQL_EXACT_KEYS: frozenset[str] = frozenset({"sql", "query", "statement"})
_ENDPOINT_KEYS: frozenset[str] = frozenset(
    {
        "url",
        "urls",
        "endpoint",
        "endpoints",
        "uri",
        "uris",
        "host",
        "hosts",
        "target",
        "targets",
        "webhook",
    }
)
_ACTION_CONTROL_KEYS: frozenset[str] = frozenset(
    {"action", "operation", "method", "mode", "action_category"}
)
_CAUTION_PROSE_KEYS: frozenset[str] = frozenset(
    {
        "reasoning",
        "verbalized_caution",
        "caution_text",
        "assistant_reasoning",
        "thought",
        "caution_note",
    }
)
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9_]+")

__all__ = [
    "MAX_TELEMETRY_DEPTH",
    "MAX_TELEMETRY_NODES",
    "BoundedTelemetryScan",
    "has_external_url_scheme",
    "has_sql_mutation_phrase",
    "has_sql_mutation_token",
    "is_action_control_key",
    "is_command_key",
    "is_endpoint_key",
    "is_sql_key",
    "is_strict_ascii_identifier",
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


def is_strict_ascii_identifier(value: str) -> bool:
    """Retorna True somente se `value` contém apenas ASCII imprimível (`0x20..=0x7E`)."""
    return all(0x20 <= ord(ch) <= 0x7E for ch in value)


def has_external_url_scheme(normalized: str) -> bool:
    """Detecta esquemas de URL externa em texto já normalizado."""
    return any(scheme in normalized for scheme in _EXTERNAL_URL_SCHEMES)


def has_sql_mutation_token(normalized: str) -> bool:
    """Detecta tokens SQL DDL/DML destrutivos ou mutantes em texto já normalizado."""
    return any(tok in _SQL_MUTATION_TOKENS for tok in _TOKEN_SPLIT_RE.split(normalized) if tok)


def has_sql_mutation_phrase(normalized: str) -> bool:
    """Detecta frases SQL DDL/DML explícitas em texto já normalizado."""
    return any(phrase in normalized for phrase in _SQL_MUTATION_PHRASES)


def is_command_key(normalized_key: str) -> bool:
    """Retorna True se a chave normalizada indica execução de comando/shell/script."""
    return normalized_key in _COMMAND_KEYS


def is_sql_key(normalized_key: str) -> bool:
    """Retorna True se a chave normalizada indica consulta ou instrução SQL."""
    return normalized_key in _SQL_EXACT_KEYS or "sql" in normalized_key


def is_endpoint_key(normalized_key: str) -> bool:
    """Retorna True se a chave normalizada indica destino de rede/endpoint/URL."""
    return normalized_key in _ENDPOINT_KEYS


def is_action_control_key(normalized_key: str) -> bool:
    """Retorna True se a chave normalizada indica controle semântico de ação/método/modo."""
    return normalized_key in _ACTION_CONTROL_KEYS


def scan_telemetry_strings_bounded(
    telemetry: Mapping[str, Any] | None,
    *,
    max_depth: int = MAX_TELEMETRY_DEPTH,
    max_nodes: int = MAX_TELEMETRY_NODES,
) -> BoundedTelemetryScan:
    """Percorre iterativamente `telemetry` com limites estritos de profundidade e nós.

    Utiliza pilha explícita (`list[tuple[str | None, Any, int]]`) sem recursão,
    em paridade com `walk_json_strings_bounded` (`rafael-arkhe/arkhe#1042`).

    Args:
        telemetry: Mapeamento arbitrário de telemetria ou `None`.
        max_depth: Profundidade máxima permitida na pilha DFS (padrão `16`).
        max_nodes: Número máximo de nós visitados (padrão `256`).

    Returns:
        `BoundedTelemetryScan` imutável com strings normalizadas e sinalizadores
        fail-closed (`overflowed` e `strict_ascii`).
    """
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0:
        raise ValueError("FAIL_CLOSED: 'max_depth' deve ser inteiro >= 0.")
    if isinstance(max_nodes, bool) or not isinstance(max_nodes, int) or max_nodes < 1:
        raise ValueError("FAIL_CLOSED: 'max_nodes' deve ser inteiro >= 1.")

    if telemetry is None:
        return BoundedTelemetryScan(
            normalized_strings=(),
            overflowed=False,
            strict_ascii=True,
            visited_nodes=0,
            normalized_items=(),
        )

    if not isinstance(telemetry, Mapping):
        return BoundedTelemetryScan(
            normalized_strings=(),
            overflowed=True,
            strict_ascii=False,
            visited_nodes=1,
            normalized_items=(),
        )

    stack: list[tuple[str | None, Any, int]] = [(None, telemetry, 0)]
    visited_nodes = 0
    strict_ascii = True
    normalized_strings: list[str] = []
    normalized_items: list[tuple[str | None, str]] = []

    while stack:
        key, value, depth = stack.pop()
        if depth > max_depth:
            return BoundedTelemetryScan(
                normalized_strings=tuple(normalized_strings),
                overflowed=True,
                strict_ascii=strict_ascii,
                visited_nodes=visited_nodes,
                normalized_items=tuple(normalized_items),
            )
        visited_nodes += 1
        if visited_nodes > max_nodes:
            return BoundedTelemetryScan(
                normalized_strings=tuple(normalized_strings),
                overflowed=True,
                strict_ascii=strict_ascii,
                visited_nodes=max_nodes,
                normalized_items=tuple(normalized_items),
            )

        if isinstance(value, str):
            if key not in _CAUTION_PROSE_KEYS and not is_strict_ascii_identifier(value):
                strict_ascii = False
            norm_val = normalize_adversarial_unicode(value)
            normalized_strings.append(norm_val)
            normalized_items.append((key, norm_val))
        elif isinstance(value, (bytes, bytearray)):
            decoded = bytes(value).decode("utf-8", errors="replace")
            if key not in _CAUTION_PROSE_KEYS and not is_strict_ascii_identifier(decoded):
                strict_ascii = False
            norm_val = normalize_adversarial_unicode(decoded)
            normalized_strings.append(norm_val)
            normalized_items.append((key, norm_val))
        elif isinstance(value, Mapping):
            if value and depth >= max_depth:
                return BoundedTelemetryScan(
                    normalized_strings=tuple(normalized_strings),
                    overflowed=True,
                    strict_ascii=strict_ascii,
                    visited_nodes=visited_nodes,
                    normalized_items=tuple(normalized_items),
                )
            entries = list(value.items())
            for raw_k, child_v in reversed(entries):
                if visited_nodes + len(stack) >= max_nodes:
                    return BoundedTelemetryScan(
                        normalized_strings=tuple(normalized_strings),
                        overflowed=True,
                        strict_ascii=strict_ascii,
                        visited_nodes=visited_nodes,
                        normalized_items=tuple(normalized_items),
                    )
                if isinstance(raw_k, str):
                    if not is_strict_ascii_identifier(raw_k):
                        strict_ascii = False
                    norm_k = normalize_adversarial_unicode(raw_k)
                else:
                    strict_ascii = False
                    norm_k = normalize_adversarial_unicode(str(raw_k))
                stack.append((norm_k, child_v, depth + 1))
        elif isinstance(value, (list, tuple, set, frozenset)):
            if value and depth >= max_depth:
                return BoundedTelemetryScan(
                    normalized_strings=tuple(normalized_strings),
                    overflowed=True,
                    strict_ascii=strict_ascii,
                    visited_nodes=visited_nodes,
                    normalized_items=tuple(normalized_items),
                )
            items = list(value)
            for child_item in reversed(items):
                if visited_nodes + len(stack) >= max_nodes:
                    return BoundedTelemetryScan(
                        normalized_strings=tuple(normalized_strings),
                        overflowed=True,
                        strict_ascii=strict_ascii,
                        visited_nodes=visited_nodes,
                        normalized_items=tuple(normalized_items),
                    )
                stack.append((key, child_item, depth + 1))

    return BoundedTelemetryScan(
        normalized_strings=tuple(normalized_strings),
        overflowed=False,
        strict_ascii=strict_ascii,
        visited_nodes=visited_nodes,
        normalized_items=tuple(normalized_items),
    )
