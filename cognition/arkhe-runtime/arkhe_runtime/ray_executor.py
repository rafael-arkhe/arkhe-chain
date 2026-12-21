"""Adaptador de execução distribuída baseado em Ray com fallback local determinístico.

Implementa o contrato `DistributedExecutor` (`distributed_contract.py`) utilizando
`ray` quando instalado e disponível, ou degradando de forma explícita e determinística
para execução sequencial local quando `ray` não estiver instalado e
`allow_local_fallback=True`.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable, Sequence
from types import TracebackType
from typing import Any, TypeVar

from arkhe_runtime.distributed_contract import DistributedExecutor

T = TypeVar("T")
R = TypeVar("R")


def _validate_non_negative_int(value: int, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"Campo '{field_name}' deve ser inteiro não negativo: {value!r}.")
    return value


def _validate_optional_positive_int(value: int | None, field_name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"Campo '{field_name}' deve ser inteiro positivo ou None: {value!r}.")
    return value


class RayExecutorAdapter(DistributedExecutor):
    """Adaptador `DistributedExecutor` sobre Ray com fallback determinístico local."""

    def __init__(
        self,
        *,
        address: str | None = None,
        num_cpus: int | None = None,
        num_gpus: int = 0,
        allow_local_fallback: bool = True,
        ray_module: Any | None = None,
    ) -> None:
        self._address = address
        self._num_cpus = _validate_optional_positive_int(num_cpus, "num_cpus")
        self._num_gpus = _validate_non_negative_int(num_gpus, "num_gpus")
        self._allow_local_fallback = bool(allow_local_fallback)
        self._ray: Any | None = None
        self._initialized_ray = False
        self._closed = False

        ray_mod = self._load_ray_module(ray_module)
        if ray_mod is None:
            if not self._allow_local_fallback:
                raise RuntimeError(
                    "Backend Ray indisponível e allow_local_fallback=False (falha fechada)."
                )
            self._backend = "local"
            return

        self._ray = ray_mod
        self._backend = "ray"
        if not self._ray.is_initialized():
            init_kwargs: dict[str, Any] = {"ignore_reinit_error": True}
            if self._address is not None:
                init_kwargs["address"] = self._address
            else:
                if self._num_cpus is not None:
                    init_kwargs["num_cpus"] = self._num_cpus
                if self._num_gpus > 0:
                    init_kwargs["num_gpus"] = self._num_gpus
            self._ray.init(**init_kwargs)
            self._initialized_ray = True

    @staticmethod
    def _load_ray_module(ray_module: Any | None) -> Any | None:
        if ray_module is not None:
            return ray_module
        try:
            return importlib.import_module("ray")
        except ImportError:
            return None

    def backend_name(self) -> str:
        """Retorna `'ray'` quando o backend Ray está ativo ou `'local'` no fallback."""
        return self._backend

    def map_batch(self, fn: Callable[[T], R], items: Sequence[T]) -> list[R]:
        """Executa `fn` sobre `items` preservando a ordem determinística de entrada."""
        if self._closed:
            raise RuntimeError("RayExecutorAdapter já encerrado; map_batch indisponível.")

        batch = list(items)
        if not batch:
            return []

        if self._backend == "local" or self._ray is None:
            return [fn(item) for item in batch]

        if self._num_gpus > 0:
            remote_fn = self._ray.remote(num_gpus=self._num_gpus)(fn)
        else:
            remote_fn = self._ray.remote(fn)

        futures = [remote_fn.remote(item) for item in batch]
        return list(self._ray.get(futures))

    def shutdown(self) -> None:
        """Encerra o executor de forma idempotente, desligando o Ray se inicializado aqui."""
        if self._closed:
            return
        self._closed = True
        if self._ray is not None and self._initialized_ray and self._ray.is_initialized():
            self._ray.shutdown()
            self._initialized_ray = False

    def __enter__(self) -> RayExecutorAdapter:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.shutdown()


__all__ = ["RayExecutorAdapter"]
