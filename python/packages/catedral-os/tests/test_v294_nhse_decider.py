"""Testes de contrato e regressão do decisor PyTorch NHSEDecider (v294)."""

from __future__ import annotations

import ast
import inspect
import os
import random
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

from catedral_os.orchestration.v294.quantum import NHSE_DQN, NHSEDecider, NHSEngine
from catedral_os.orchestration.v294.quantum import nhse_decider as nhse_decider_mod

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
NHSE_DECIDER_PATH = Path(nhse_decider_mod.__file__).resolve()


def test_nhse_decider_import_without_torch_and_action_dim_contract() -> None:
    """Guardrail #1: importável sem torch, fail-closed na instanciação e respeita action_dim."""
    # 1. Importação isolada sem torch deve ter sucesso e falhar fechado ao instanciar.
    env = dict(os.environ)
    existing_pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{PACKAGE_ROOT}{os.pathsep}{existing_pythonpath}"
        if existing_pythonpath
        else str(PACKAGE_ROOT)
    )
    script = (
        "import inspect, sys\n"
        "sys.modules['torch'] = None\n"
        "sys.modules['torch.nn'] = None\n"
        "from catedral_os.orchestration.v294.quantum import NHSE_DQN, NHSEDecider\n"
        "from catedral_os.orchestration.v294.quantum import nhse_decider\n"
        "assert nhse_decider.TORCH_AVAILABLE is False\n"
        "sig = inspect.signature(NHSEDecider.__init__)\n"
        "assert 'device' in sig.parameters and sig.parameters['device'].default is None\n"
        "for cls in (NHSE_DQN, NHSEDecider):\n"
        "    try:\n"
        "        cls()\n"
        "    except RuntimeError:\n"
        "        pass\n"
        "    else:\n"
        "        raise AssertionError(f'{cls.__name__} deveria levantar RuntimeError sem torch')\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Falha ao importar sem torch:\n{proc.stderr}\n{proc.stdout}"

    # 2. Contrato estático: usa torch.as_tensor e torch.inference_mode.
    source = inspect.getsource(nhse_decider_mod)
    assert "torch.as_tensor" in source
    assert "torch.inference_mode" in source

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
        assert decider_large.action_dim == 7
        assert decider_large.device.type == "cpu"
        actions_large = {decider_large.act(state, epsilon=1.0) for _ in range(120)}
        assert actions_large == set(range(7))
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
        with pytest.raises(RuntimeError, match="torch"):
            NHSEDecider(state_dim=6, action_dim=7, device="cpu", seed=123)
        with pytest.raises(RuntimeError, match="torch"):
            NHSE_DQN(state_dim=6, hidden_dim=16, output_dim=7)

        # Mesmo sem torch instalado no ambiente, valida que act() usa self.action_dim.
        decider_large = object.__new__(NHSEDecider)
        decider_large.action_dim = 7
        decider_large.epsilon = 1.0
        decider_large.rng = random.Random(123)
        actions_large = {decider_large.act(state, epsilon=1.0) for _ in range(120)}
        assert actions_large == set(range(7))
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
def test_nhse_decider_eval_train_inference_mode_and_learn() -> None:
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

    def _capture_mode(module: torch.nn.Module, _inputs: tuple[object, ...]) -> None:
        observed_modes.append((module.training, torch.is_inference_mode_enabled()))

    hook = decider.q_net.register_forward_pre_hook(_capture_mode)
    try:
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
        action_after = decider.act(state, epsilon=0.0)
        assert 0 <= action_after < 5
        assert decider.q_net.training is False
        assert observed_modes[-1] == (False, True)
    finally:
        hook.remove()


@pytest.mark.skipif(
    not nhse_decider_mod.TORCH_AVAILABLE,
    reason="torch não instalado neste ambiente",
)
def test_nhse_decider_deterministic_seed_initialization() -> None:
    """Mesma seed deve produzir pesos iniciais, ações e perda idênticos sem depender do RNG global."""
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
    decider_c = NHSEDecider(
        nhse_engine=NHSEngine(N=6, seed=99),
        state_dim=6,
        action_dim=5,
        batch_size=4,
        seed=99,
        device="cpu",
    )

    for (name_a, param_a), (name_b, param_b) in zip(
        decider_a.q_net.named_parameters(),
        decider_b.q_net.named_parameters(),
        strict=True,
    ):
        assert name_a == name_b
        assert torch.equal(param_a, param_b), f"Parâmetro {name_a} divergiu com a mesma seed"

    any_diff = any(
        not torch.equal(param_a, param_c)
        for param_a, param_c in zip(
            decider_a.q_net.parameters(),
            decider_c.q_net.parameters(),
            strict=True,
        )
    )
    assert any_diff, "Seeds diferentes deveriam produzir pesos iniciais distintos"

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
def test_nhse_decider_rejects_invalid_dims() -> None:
    """action_dim < 1 e state_dim < 1 devem falhar imediatamente com ValueError."""
    with pytest.raises(ValueError, match="action_dim"):
        NHSEDecider(action_dim=0, device="cpu")
    with pytest.raises(ValueError, match="state_dim"):
        NHSEDecider(state_dim=0, device="cpu")
    assert isinstance(NHSE_DQN(6, 16, 3), object)
