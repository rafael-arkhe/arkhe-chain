"""Testes de contrato do módulo v294 NHSEDecider (import sem torch, action_dim, eval/train e seed)."""

from __future__ import annotations

import inspect
import os
import random
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

from catedral_os.orchestration.v294.quantum import nhse_decider
from catedral_os.orchestration.v294.quantum.nhse_decider import NHSE_DQN, NHSEDecider

PACKAGE_ROOT = Path(__file__).resolve().parents[1]


def test_nhse_decider_import_without_torch_and_action_dim_contract() -> None:
    """Garante importação limpa sem torch (fail-closed na instância) e contrato de action_dim."""
    # 1. Importação isolada sem torch instalado/disponível deve ter sucesso e falhar fechado ao instanciar.
    env = dict(os.environ)
    existing_pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{PACKAGE_ROOT}{os.pathsep}{existing_pythonpath}"
        if existing_pythonpath
        else str(PACKAGE_ROOT)
    )
    script = (
        "import sys\n"
        "sys.modules['torch'] = None\n"
        "sys.modules['torch.nn'] = None\n"
        "from catedral_os.orchestration.v294.quantum import NHSE_DQN, NHSEDecider\n"
        "from catedral_os.orchestration.v294.quantum import nhse_decider\n"
        "assert nhse_decider.TORCH_AVAILABLE is False\n"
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

    # 2. Contrato estático: sem construtores legados FloatTensor/LongTensor e com torch.as_tensor.
    source = inspect.getsource(nhse_decider)
    assert "FloatTensor" not in source
    assert "LongTensor" not in source
    assert "torch.as_tensor" in source
    assert "torch.inference_mode" in source

    # 3. Contrato de action_dim: exploração epsilon-greedy respeita self.action_dim (não hardcoded 4).
    state = np.zeros(6, dtype=np.float32)
    if nhse_decider.TORCH_AVAILABLE:
        decider = NHSEDecider(state_dim=6, action_dim=7, device="cpu", seed=123)
        assert decider.action_dim == 7
        assert str(decider.device) == "cpu"
        sampled_actions = {decider.act(state, epsilon=1.0) for _ in range(120)}
        assert sampled_actions == set(range(7))
        assert any(a >= 4 for a in sampled_actions)
    else:
        with pytest.raises(RuntimeError, match="torch"):
            NHSEDecider(state_dim=6, action_dim=7, device="cpu", seed=123)
        with pytest.raises(RuntimeError, match="torch"):
            NHSE_DQN(state_dim=6, hidden_dim=16, output_dim=7)

        # Mesmo sem torch, o ramo de exploração de act() deve respeitar self.action_dim.
        stub = object.__new__(NHSEDecider)
        stub.action_dim = 7
        stub.epsilon = 1.0
        stub.rng = random.Random(123)
        sampled_actions = {NHSEDecider.act(stub, state, epsilon=1.0) for _ in range(120)}
        assert sampled_actions == set(range(7))
        assert any(a >= 4 for a in sampled_actions)


@pytest.mark.skipif(not nhse_decider.TORCH_AVAILABLE, reason="torch não instalado neste ambiente")
def test_nhse_decider_eval_train_inference_mode_and_learn() -> None:
    """Verifica alternância eval()/inference_mode() em act() e train() em learn()."""
    import torch

    decider = NHSEDecider(
        state_dim=6,
        action_dim=5,
        batch_size=4,
        device="cpu",
        seed=7,
    )
    observed_act_modes: list[tuple[bool, bool]] = []

    def _capture_mode(module: torch.nn.Module, _inputs: tuple[object, ...]) -> None:
        observed_act_modes.append((module.training, torch.is_inference_mode_enabled()))

    hook = decider.q_net.register_forward_pre_hook(_capture_mode)
    try:
        state = np.linspace(0.1, 0.6, 6, dtype=np.float32)
        action = decider.act(state, epsilon=0.0)
        assert 0 <= action < 5
        assert observed_act_modes == [(False, True)]
        assert decider.q_net.training is False
    finally:
        hook.remove()

    for i in range(6):
        s = np.full(6, float(i) * 0.1, dtype=np.float32)
        ns = np.full(6, float(i + 1) * 0.1, dtype=np.float32)
        decider.remember(s, i % 5, reward=0.5 + 0.1 * i, next_state=ns, done=(i == 5))

    loss = decider.learn()
    assert np.isfinite(loss)
    assert loss >= 0.0
    assert decider.q_net.training is True
    assert decider.target_net.training is False

    # Novo act() deve retornar para eval() sob inference_mode().
    action_after = decider.act(np.ones(6, dtype=np.float32), epsilon=0.0)
    assert 0 <= action_after < 5
    assert decider.q_net.training is False


@pytest.mark.skipif(not nhse_decider.TORCH_AVAILABLE, reason="torch não instalado neste ambiente")
def test_nhse_decider_deterministic_seed_initialization() -> None:
    """Verifica que seed produz inicialização idêntica de pesos sem depender do RNG global."""
    import torch

    decider_a = NHSEDecider(state_dim=6, action_dim=5, device="cpu", seed=42)
    # Perturba o RNG global do PyTorch entre as duas instanciações.
    _ = torch.randn(256)
    decider_b = NHSEDecider(state_dim=6, action_dim=5, device="cpu", seed=42)
    decider_c = NHSEDecider(state_dim=6, action_dim=5, device="cpu", seed=99)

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

    probe = np.array([0.2, 0.4, 0.6, 0.8, 1.0, 0.3], dtype=np.float32)
    assert decider_a.act(probe, epsilon=0.0) == decider_b.act(probe, epsilon=0.0)
