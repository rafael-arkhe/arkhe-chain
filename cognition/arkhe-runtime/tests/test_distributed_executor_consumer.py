"""Testes de consumidor para o contrato `DistributedExecutor` e `RayExecutorAdapter`."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from arkhe_runtime.distributed_contract import DistributedExecutor
from arkhe_runtime.ray_executor import RayExecutorAdapter


class _FakeRemoteHandle:
    def __init__(self, fn: Callable[[Any], Any]) -> None:
        self._fn = fn

    def remote(self, item: Any) -> Any:
        return self._fn(item)


class _FakeRayModule:
    def __init__(self) -> None:
        self.initialized = False
        self.init_calls: list[dict[str, Any]] = []
        self.remote_options: list[dict[str, Any]] = []
        self.shutdown_calls = 0

    def is_initialized(self) -> bool:
        return self.initialized

    def init(self, **kwargs: Any) -> None:
        self.init_calls.append(kwargs)
        self.initialized = True

    def remote(self, fn: Callable[[Any], Any] | None = None, **kwargs: Any) -> Any:
        if fn is not None:
            self.remote_options.append({})
            return _FakeRemoteHandle(fn)

        self.remote_options.append(kwargs)

        def _decorator(wrapped: Callable[[Any], Any]) -> _FakeRemoteHandle:
            return _FakeRemoteHandle(wrapped)

        return _decorator

    def get(self, futures: list[Any]) -> list[Any]:
        return list(futures)

    def shutdown(self) -> None:
        self.shutdown_calls += 1
        self.initialized = False


def test_ray_executor_adapter_honors_contract_and_local_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Garante conformidade com DistributedExecutor e fallback local determinístico sem Ray."""

    def _raise_missing_ray(name: str) -> Any:
        raise ModuleNotFoundError(f"No module named '{name}'")

    monkeypatch.setattr("arkhe_runtime.ray_executor.importlib.import_module", _raise_missing_ray)

    executor = RayExecutorAdapter(num_gpus=0, allow_local_fallback=True)
    assert isinstance(executor, DistributedExecutor)
    assert executor.backend_name() == "local"

    items = [3, 1, 4, 1, 5]
    result_a = executor.map_batch(lambda x: x * x + 1, items)
    result_b = executor.map_batch(lambda x: x * x + 1, items)
    assert result_a == [10, 2, 17, 2, 26]
    assert result_a == result_b
    assert executor.map_batch(lambda x: x, []) == []

    executor.shutdown()
    # Idempotência de shutdown
    executor.shutdown()

    with pytest.raises(RuntimeError, match="encerrado"):
        executor.map_batch(lambda x: x, [1])


def test_ray_executor_adapter_fails_closed_without_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sem Ray instalado e com allow_local_fallback=False deve falhar de forma fechada."""

    def _raise_missing_ray(name: str) -> Any:
        raise ModuleNotFoundError(f"No module named '{name}'")

    monkeypatch.setattr("arkhe_runtime.ray_executor.importlib.import_module", _raise_missing_ray)

    with pytest.raises(RuntimeError, match="Backend Ray indisponível"):
        RayExecutorAdapter(allow_local_fallback=False)


def test_ray_executor_adapter_delegates_to_ray_backend() -> None:
    """Quando Ray está disponível, delega init, remote com GPU, get e shutdown."""
    fake_ray = _FakeRayModule()
    with RayExecutorAdapter(num_cpus=4, num_gpus=2, ray_module=fake_ray) as executor:
        assert isinstance(executor, DistributedExecutor)
        assert executor.backend_name() == "ray"
        assert fake_ray.init_calls == [{"ignore_reinit_error": True, "num_cpus": 4, "num_gpus": 2}]

        results = executor.map_batch(lambda x: x + 10, [1, 2, 3])
        assert results == [11, 12, 13]
        assert fake_ray.remote_options == [{"num_gpus": 2}]

    assert fake_ray.shutdown_calls == 1
    assert not fake_ray.is_initialized()
