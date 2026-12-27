"""Testes de contrato e regressão do decisor PyTorch NHSEDecider (v294)."""

from __future__ import annotations

import ast
import importlib.util
import inspect
import random
import sys
from pathlib import Path

import numpy as np
import pytest

from catedral_os.orchestration.v294.quantum import NHSE_DQN, NHSEDecider, NHSEngine
from catedral_os.orchestration.v294.quantum import nhse_decider as nhse_decider_mod

NHSE_DECIDER_PATH = Path(nhse_decider_mod.__file__).resolve()


def _load_nhse_decider_without_torch(monkeypatch: pytest.MonkeyPatch):
    """Carrega nhse_decider.py em módulo isolado simulando ausência de torch."""
    with monkeypatch.context() as mp:
        mp.setitem(sys.modules, "torch", None)
        mp.setitem(sys.modules, "torch.nn", None)

        module_name = "_catedral_os_nhse_decider_no_torch_test"
        mp.delitem(sys.modules, module_name, raising=False)

        spec = importlib.util.spec_from_file_location(module_name, NHSE_DECIDER_PATH)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        mp.setitem(sys.modules, module_name, module)
        spec.loader.exec_module(module)
        return module


def test_nhse_decider_import_without_torch_and_action_dim_contract(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Guardrail #1: importável sem torch, fail-closed na instanciação e respeita action_dim."""
    # 1. Importação sem torch não deve falhar (nem NHSE_DQN nem NHSEDecider).
    mod_no_torch = _load_nhse_decider_without_torch(monkeypatch)
    assert mod_no_torch.TORCH_AVAILABLE is False
    assert hasattr(mod_no_torch, "NHSE_DQN")
    assert hasattr(mod_no_torch, "NHSEDecider")

    with pytest.raises(RuntimeError, match="torch"):
        mod_no_torch.NHSE_DQN()

    with pytest.raises(RuntimeError, match="torch"):
        mod_no_torch.NHSEDecider()

    # 2. Contrato de assinatura: parâmetro opcional device: str | None = None.
    sig = inspect.signature(mod_no_torch.NHSEDecider.__init__)
    assert "device" in sig.parameters
    assert sig.parameters["device"].default is None

    # 3. Contrato de action_dim na exploração epsilon-greedy.
    state = np.zeros(6, dtype=np.float32)
    if nhse_decider_mod.TORCH_AVAILABLE:
        decider_large = NHSEDecider(
            nhse_engine=NHSEngine(N=6, seed=11),
            state_dim=6,
            action_dim=7,
            seed=123,
            device="cpu",
        )
        assert decider_large.device.type == "cpu"
        actions_large = [decider_large.act(state, epsilon=1.0) for _ in range(100)]
        assert all(0 <= action < 7 for action in actions_large)
        assert any(action >= 4 for action in actions_large)

        greedy_action = decider_large.act(state, epsilon=0.0)
        assert 0 <= greedy_action < 7

        decider_small = NHSEDecider(
            nhse_engine=NHSEngine(N=6, seed=11),
            state_dim=6,
            action_dim=2,
            seed=123,
            device="cpu",
        )
        actions_small = [decider_small.act(state, epsilon=1.0) for _ in range(50)]
        assert set(actions_small) <= {0, 1}
    else:
        # Mesmo sem torch instalado no ambiente, valida que act() usa self.action_dim.
        decider_large = object.__new__(NHSEDecider)
        decider_large.action_dim = 7
        decider_large.epsilon = 1.0
        decider_large.rng = random.Random(123)
        actions_large = [decider_large.act(state, epsilon=1.0) for _ in range(100)]
        assert all(0 <= action < 7 for action in actions_large)
        assert any(action >= 4 for action in actions_large)

        decider_small = object.__new__(NHSEDecider)
        decider_small.action_dim = 2
        decider_small.epsilon = 1.0
        decider_small.rng = random.Random(123)
        actions_small = [decider_small.act(state, epsilon=1.0) for _ in range(50)]
        assert set(actions_small) <= {0, 1}


def test_nhse_decider_no_legacy_tensor_constructors() -> None:
    """Garante remoção dos construtores legados FloatTensor/LongTensor."""
    source = NHSE_DECIDER_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)
    legacy_attrs = {
        node.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute) and node.attr in {"FloatTensor", "LongTensor"}
    }
    assert not legacy_attrs, f"Construtores legados encontrados: {legacy_attrs}"


@pytest.mark.skipif(
    not nhse_decider_mod.TORCH_AVAILABLE,
    reason="torch não instalado neste ambiente",
)
def test_nhse_decider_eval_inference_mode_and_train_toggle() -> None:
    """Verifica alternância eval()+inference_mode() em act() e train() em learn()."""
    import torch

    decider = NHSEDecider(
        nhse_engine=NHSEngine(N=6, seed=7),
        state_dim=6,
        action_dim=5,
        batch_size=4,
        seed=7,
        device="cpu",
    )

    observed_modes: list[tuple[bool, bool]] = []
    original_forward = decider.q_net.forward

    def spy_forward(x: torch.Tensor) -> torch.Tensor:
        observed_modes.append((decider.q_net.training, torch.is_inference_mode_enabled()))
        return original_forward(x)

    decider.q_net.forward = spy_forward  # type: ignore[method-assign]

    state = np.array([0.9, 0.5, 0.8, 1.2, 0.7, 0.4], dtype=np.float32)
    action = decider.act(state, epsilon=0.0)
    assert 0 <= action < 5
    assert decider.q_net.training is False
    assert observed_modes[-1] == (False, True)

    for idx in range(6):
        next_state = state + 0.01 * (idx + 1)
        decider.remember(state, idx % 5, 0.5 + 0.1 * idx, next_state, idx == 5)

    loss = decider.learn()
    assert np.isfinite(loss) and loss >= 0.0
    assert decider.q_net.training is True
    assert decider.target_net.training is False
    assert observed_modes[-1] == (True, False)

    # Nova inferência deve restaurar eval() + inference_mode().
    decider.act(state, epsilon=0.0)
    assert decider.q_net.training is False
    assert observed_modes[-1] == (False, True)


@pytest.mark.skipif(
    not nhse_decider_mod.TORCH_AVAILABLE,
    reason="torch não instalado neste ambiente",
)
def test_nhse_decider_seed_deterministic_weights_and_updates() -> None:
    """Mesma seed deve produzir pesos iniciais, ações e perda idênticos mesmo com ruído no RNG global."""
    import torch

    decider_a = NHSEDecider(
        nhse_engine=NHSEngine(N=6, seed=99),
        state_dim=6,
        action_dim=5,
        batch_size=4,
        seed=42,
        device="cpu",
    )

    # Perturba o gerador global do PyTorch entre as instanciações.
    _ = torch.randn(512)

    decider_b = NHSEDecider(
        nhse_engine=NHSEngine(N=6, seed=99),
        state_dim=6,
        action_dim=5,
        batch_size=4,
        seed=42,
        device="cpu",
    )

    for (name_a, param_a), (name_b, param_b) in zip(
        decider_a.q_net.named_parameters(),
        decider_b.q_net.named_parameters(),
        strict=True,
    ):
        assert name_a == name_b
        assert torch.equal(param_a, param_b)

    state = np.array([0.95, 0.5, 0.8, 1.5, 0.9, 0.3], dtype=np.float32)
    assert decider_a.act(state, epsilon=0.0) == decider_b.act(state, epsilon=0.0)

    for idx in range(6):
        next_state = state + 0.02 * (idx + 1)
        decider_a.remember(state, idx % 5, 1.0 + 0.1 * idx, next_state, False)
        decider_b.remember(state, idx % 5, 1.0 + 0.1 * idx, next_state, False)

    loss_a = decider_a.learn()
    loss_b = decider_b.learn()
    assert loss_a == pytest.approx(loss_b, rel=0.0, abs=1e-7)


@pytest.mark.skipif(
    not nhse_decider_mod.TORCH_AVAILABLE,
    reason="torch não instalado neste ambiente",
)
def test_nhse_decider_rejects_invalid_action_dim() -> None:
    """action_dim < 1 deve falhar imediatamente com ValueError."""
    with pytest.raises(ValueError, match="action_dim"):
        NHSEDecider(action_dim=0, device="cpu")
    assert isinstance(NHSE_DQN(6, 16, 3), object)
