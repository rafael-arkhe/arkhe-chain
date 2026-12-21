"""Configuração de testes do pacote `arkhe_rf` (resolução via `--import-mode=importlib`)."""

from pathlib import Path

import pytest

_PACKAGE_ROOT = Path(__file__).resolve().parent


class _FlatLayoutRootPlugin:
    """Impede o pytest de coletar `arkhe-rf/` como `Package` com nome inválido."""

    @pytest.hookimpl(tryfirst=True)
    def pytest_collect_directory(self, path: Path, parent: pytest.Collector) -> pytest.Collector | None:
        if path.resolve() == _PACKAGE_ROOT:
            return pytest.Dir.from_parent(parent, path=path)
        return None


def pytest_configure(config: pytest.Config) -> None:
    """Registra o coletor de diretório apenas para a raiz flat-layout de `arkhe-rf`."""
    if not config.pluginmanager.has_plugin("arkhe_rf_flat_layout_root"):
        config.pluginmanager.register(_FlatLayoutRootPlugin(), name="arkhe_rf_flat_layout_root")
