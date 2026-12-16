"""Configuração de pytest para `quadratic-agi` (opt-in para testes `very_slow`)."""

from __future__ import annotations

import pytest


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--run-very-slow",
        action="store_true",
        default=False,
        help="Executa testes marcados como very_slow (>5min).",
    )


def pytest_collection_modifyitems(
    config: pytest.Config,
    items: list[pytest.Item],
) -> None:
    if config.getoption("--run-very-slow"):
        return
    skip_very_slow = pytest.mark.skip(reason="use --run-very-slow para executar")
    for item in items:
        if "very_slow" in item.keywords:
            item.add_marker(skip_very_slow)
