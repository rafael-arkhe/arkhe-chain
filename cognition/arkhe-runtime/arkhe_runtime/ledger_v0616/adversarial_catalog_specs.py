"""Especificações estáticas de domínios e casos `T-001..T-115` do catálogo adversarial.

Este módulo declara as tabelas estáticas imutáveis (`_DOMAIN_RANGES` e
`_EXPLICIT_CASE_SPECS`) consumidas por `adversarial_catalog.py`, preservando
acesso `O(1)` por `test_id` e zero `assert` em código de produção.
"""

from __future__ import annotations

_DOMAIN_RANGES: tuple[tuple[int, int, str, str], ...] = ()

_EXPLICIT_CASE_SPECS: dict[str, tuple[str, str]] = {}

__all__ = [
    "_DOMAIN_RANGES",
    "_EXPLICIT_CASE_SPECS",
]
