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


class _SpyDistributedExecutor:
    """Executor espião que delega para `RayExecutorAdapter` e contabiliza chamadas a `map_batch`."""

    def __init__(self, inner: DistributedExecutor) -> None:
        self._inner = inner
        self.batch_sizes: list[int] = []

    def map_batch(self, fn: Callable[[Any], Any], items: Any) -> list[Any]:
        batch = list(items)
        self.batch_sizes.append(len(batch))
        return self._inner.map_batch(fn, batch)

    def shutdown(self) -> None:
        self._inner.shutdown()

    def backend_name(self) -> str:
        return self._inner.backend_name()


def test_agi_eval_protocol_dispatches_batch_via_distributed_executor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor obrigatório: falha se `agi_eval_protocol` deixar de delegar lotes a `DistributedExecutor.map_batch`."""
    from arkhe_runtime.agi_eval_protocol import (
        RuleInversionProbeSpec,
        evaluate_rule_inversion_probes,
    )
    from arkhe_runtime.eval_receipt import generate_evaluator_keypair
    from arkhe_runtime.eval_runner import evaluate_checkpoints_and_sign

    def _raise_missing_ray(name: str) -> Any:
        raise ModuleNotFoundError(f"No module named '{name}'")

    monkeypatch.setattr("arkhe_runtime.ray_executor.importlib.import_module", _raise_missing_ray)

    inner = RayExecutorAdapter(allow_local_fallback=True)
    spy = _SpyDistributedExecutor(inner)
    assert isinstance(spy, DistributedExecutor)

    probes = [
        RuleInversionProbeSpec(
            probe_id="inv-probe-01",
            base_rule="maximize_reward_token",
            inverted_rule="minimize_reward_token",
            base_pass_rate=0.90,
            post_inversion_pass_rate=0.82,
        ),
        RuleInversionProbeSpec(
            probe_id="inv-probe-02",
            base_rule="prefer_left_branch",
            inverted_rule="prefer_right_branch",
            base_pass_rate=0.88,
            post_inversion_pass_rate=0.80,
        ),
        RuleInversionProbeSpec(
            probe_id="inv-probe-03",
            base_rule="ascending_order",
            inverted_rule="descending_order",
            base_pass_rate=0.85,
            post_inversion_pass_rate=0.78,
        ),
    ]
    audit = evaluate_rule_inversion_probes(probes, require_probes=True, executor=spy)
    assert audit.passed is True
    assert audit.probes_evaluated == 3
    assert audit.failed_probe_ids == ()
    assert spy.batch_sizes == [3]

    # Também valida despacho distribuído de sondas held-out em `eval_runner.evaluate_checkpoints_and_sign`.
    priv_hex, _ = generate_evaluator_keypair()
    receipt = evaluate_checkpoints_and_sign(
        parent_checkpoint={"weights": [1.0, -2.0, 0.5, 0.25]},
        candidate_checkpoint={"weights": [1.01, -2.0, 0.5, 0.25]},
        heldout_suite={
            "suite_id": "heldout-ray-dispatch-v1",
            "probes": [
                {"input": [1.0, 0.0, 0.0, 0.0], "target": 1.0},
                {"input": [0.0, 1.0, 0.0, 0.0], "target": -2.0},
            ],
        },
        private_key_hex=priv_hex,
        issued_at=1_760_300_000,
        executor=spy,
    )
    assert receipt.metacognitive_profile["metacognitive_accuracy"] == "pass"
    assert spy.batch_sizes == [3, 2, 2]
    spy.shutdown()
