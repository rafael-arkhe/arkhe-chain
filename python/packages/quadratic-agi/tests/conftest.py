"""Configuração pytest para a suíte de testes de `quadratic-agi`.

Ignora testes marcados com `very_slow` (por exemplo, enumeração k=5) por padrão,
a menos que `--run-very-slow` seja fornecido explicitamente na linha de comando.
"""

from __future__ import annotations

import pytest


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--run-very-slow",
        action="store_true",
        default=False,
        help="Executa testes marcados como very_slow (ex.: k=5 CP-SAT).",
    )


def pytest_collection_modifyitems(
    config: pytest.Config, items: list[pytest.Item]
) -> None:
    if config.getoption("--run-very-slow"):
        return
    skip_very_slow = pytest.mark.skip(
        reason="Ignorado por padrão; informe --run-very-slow para executar."
    )
    for item in items:
        if "very_slow" in item.keywords:
            item.add_marker(skip_very_slow)
