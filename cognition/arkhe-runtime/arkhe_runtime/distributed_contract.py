"""Contrato mínimo de execução distribuída para lotes no `arkhe-runtime`.

Define o protocolo estrutural `DistributedExecutor` desacoplado de backends
específicos (como Ray), permitindo execução distribuída com fallback local
determinístico em ambientes sem cluster ativo.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Protocol, TypeVar, runtime_checkable

T = TypeVar("T")
R = TypeVar("R")


@runtime_checkable
class DistributedExecutor(Protocol):
    """Protocolo canônico para executores de lotes distribuídos ou locais."""

    def map_batch(self, fn: Callable[[T], R], items: Sequence[T]) -> list[R]:
        """Aplica `fn` a cada item de `items` preservando a ordem determinística."""
        ...

    def shutdown(self) -> None:
        """Libera recursos do backend de execução de forma idempotente."""
        ...

    def backend_name(self) -> str:
        """Retorna o identificador canônico do backend ativo (ex.: `'ray'` ou `'local'`)."""
        ...


__all__ = ["DistributedExecutor"]
