"""Testes do NHSEDecider e CatedralOSv294 (contrato sem torch, action_dim e caminho PyTorch)."""

from __future__ import annotations

import ast
import builtins
import contextlib
import importlib
import inspect
import os
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import numpy as np
import pytest

from catedral_os.orchestration.v294.orchestrator import CatedralOSv294
from catedral_os.orchestration.v294.quantum import NHSE_DQN, NHSEDecider, NHSEngine
from catedral_os.orchestration.v294.quantum import nhse_decider as nhse_decider_mod

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
NHSE_DECIDER_PATH = Path(nhse_decider_mod.__file__).resolve()


def _reload_nhse_decider_without_torch(monkeypatch: pytest.MonkeyPatch):
    """Recarrega nhse_decider simulando ambiente sem PyTorch instalado."""
    real_import = builtins.__import__

    def _blocked_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "torch" or name.startswith("torch."):
            raise ImportError("torch bloqueado no teste")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", _blocked_import)
    for mod_name in list(sys.modules):
        if mod_name == "torch" or mod_name.startswith("torch."):
            monkeypatch.delitem(sys.modules, mod_name, raising=False)

    reloaded = importlib.reload(nhse_decider_mod)
    return reloaded


def test_nhse_decider_import_without_torch_and_action_dim_contract(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Valida import sem torch, falha fechada por padrão, fallback explícito e contrato action_dim."""
    # 1. Importação isolada em subprocesso sem torch deve ter sucesso e falhar fechado ao instanciar.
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
        "    except ImportError:\n"
        "        pass\n"
        "    else:\n"
        "        raise AssertionError(f'{cls.__name__} deveria levantar ImportError sem torch')\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Falha ao importar sem torch:\n{proc.stderr}\n{proc.stdout}"

    # 2. Contrato estático: sem construtores legados FloatTensor/LongTensor e com torch.as_tensor/inference_mode.
    source = inspect.getsource(nhse_decider_mod)
    assert "FloatTensor" not in source
    assert "LongTensor" not in source
    assert "torch.as_tensor" in source
    assert "torch.inference_mode" in source

    # 3. Contrato em memória sem torch: fail-closed por padrão e fallback explícito em NumPy.
    mod = _reload_nhse_decider_without_torch(monkeypatch)
    try:
        assert mod.TORCH_AVAILABLE is False

        # NHSE_DQN permanece importável, mas falha fechado ao instanciar sem torch
        with pytest.raises(ImportError, match="PyTorch"):
            mod.NHSE_DQN()

        # NHSEDecider falha fechado por padrão (allow_numpy_fallback=False)
        with pytest.raises(ImportError, match="allow_numpy_fallback=True"):
            mod.NHSEDecider(seed=42)

        # Fallback explícito em NumPy respeita action_dim < 4 e action_dim > 4
        for action_dim in (2, 4, 6):
            decider = mod.NHSEDecider(
                nhse_engine=NHSEngine(N=8, kappa=0.5, seed=7),
                state_dim=6,
                action_dim=action_dim,
                epsilon=1.0,
                seed=123,
                allow_numpy_fallback=True,
            )
            assert decider.backend == "numpy_fallback"
            assert decider.device == "cpu"

            state = np.array([0.9, 0.5, 0.8, 1.5, 0.92, 1.35], dtype=np.float32)

            # Exploração (epsilon=1.0) deve respeitar estritamente [0, action_dim)
            explored = [decider.act(state, epsilon=1.0) for _ in range(120)]
            assert all(0 <= a < action_dim for a in explored)
            assert set(explored) == set(range(action_dim))

            # Política gulosa (epsilon=0.0) é determinística e respeita [0, action_dim)
            greedy_a = decider.act(state, epsilon=0.0)
            greedy_b = decider.act(state, epsilon=0.0)
            assert greedy_a == greedy_b
            assert 0 <= greedy_a < action_dim

            # remember() valida limites de ação e learn() não mascara ausência de DQN
            decider.remember(state, greedy_a, 1.0, state, False)
            with pytest.raises(ValueError, match="action deve estar em"):
                decider.remember(state, action_dim, 1.0, state, False)
            with pytest.raises(ValueError, match="action deve estar em"):
                decider.remember(state, -1, 1.0, state, False)
            assert decider.learn() == 0.0

        # CatedralOSv294 falha fechado sem allow_numpy_fallback e sinaliza backend no modo explícito
        monkeypatch.setattr(
            "catedral_os.orchestration.v294.orchestrator.NHSEDecider",
            mod.NHSEDecider,
        )
        with pytest.raises(ImportError, match="allow_numpy_fallback=True"):
            CatedralOSv294(N=6, seed=42, ledger_path=str(tmp_path / "fail_closed.jsonl"))

        os_v294 = CatedralOSv294(
            N=6,
            seed=42,
            ledger_path=str(tmp_path / "fallback.jsonl"),
            allow_numpy_fallback=True,
        )
        entry = os_v294.step()
        assert entry["backend"] == "numpy_fallback"
        assert entry["loss"] == 0.0
        assert 0 <= entry["action"] < 4
        assert os_v294.summary()["backend"] == "numpy_fallback"
    finally:
        monkeypatch.undo()
        importlib.reload(nhse_decider_mod)


def test_nhse_decider_validates_hyperparameters_and_state_shape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valida rejeição de dimensões e hiperparâmetros inválidos."""
    monkeypatch.setattr(nhse_decider_mod, "TORCH_AVAILABLE", False)

    with pytest.raises(ValueError, match="state_dim"):
        nhse_decider_mod.NHSEDecider(state_dim=0, allow_numpy_fallback=True)
    with pytest.raises(ValueError, match="action_dim"):
        nhse_decider_mod.NHSEDecider(action_dim=0, allow_numpy_fallback=True)
    with pytest.raises(ValueError, match="epsilon"):
        nhse_decider_mod.NHSEDecider(epsilon=1.5, allow_numpy_fallback=True)

    decider = nhse_decider_mod.NHSEDecider(state_dim=6, action_dim=3, allow_numpy_fallback=True)
    with pytest.raises(ValueError, match="Estado deve ter formato"):
        decider.act(np.zeros(4, dtype=np.float32))


def _build_fake_torch() -> tuple[types.ModuleType, types.ModuleType, dict[str, Any]]:
    """Constrói um módulo torch minimalista em NumPy para validar o caminho PyTorch sem dependência pesada."""
    records: dict[str, Any] = {
        "devices": [],
        "manual_seeds": [],
        "zero_grad_calls": [],
        "clip_grad_calls": [],
        "step_calls": 0,
    }

    class _FakeTensor:
        def __init__(self, data, dtype=np.float32, device="cpu"):
            self.data = np.asarray(data, dtype=dtype)
            self.device = device

        def unsqueeze(self, dim: int) -> _FakeTensor:
            return _FakeTensor(np.expand_dims(self.data, axis=dim), self.data.dtype, self.device)

        def squeeze(self, dim: int) -> _FakeTensor:
            return _FakeTensor(np.squeeze(self.data, axis=dim), self.data.dtype, self.device)

        def argmax(self, dim: int) -> _FakeTensor:
            return _FakeTensor(np.argmax(self.data, axis=dim), np.int64, self.device)

        def gather(self, dim: int, index: _FakeTensor) -> _FakeTensor:
            gathered = np.take_along_axis(self.data, index.data, axis=dim)
            return _FakeTensor(gathered, self.data.dtype, self.device)

        def item(self):
            return self.data.item()

        def backward(self) -> None:
            records["backward_called"] = True

        def __mul__(self, other):
            rhs = other.data if isinstance(other, _FakeTensor) else other
            return _FakeTensor(self.data * rhs, np.float32, self.device)

        def __rmul__(self, other):
            return self.__mul__(other)

        def __add__(self, other):
            rhs = other.data if isinstance(other, _FakeTensor) else other
            return _FakeTensor(self.data + rhs, np.float32, self.device)

        def __rsub__(self, other):
            lhs = other.data if isinstance(other, _FakeTensor) else other
            return _FakeTensor(lhs - self.data, np.float32, self.device)

    class _FakeModule:
        def __init__(self):
            self.training = True
            self._state_version = 0

        def to(self, device):
            self.device = device
            return self

        def eval(self):
            self.training = False
            return self

        def train(self, mode: bool = True):
            self.training = mode
            return self

        def parameters(self):
            return [_FakeTensor([1.0], np.float32)]

        def state_dict(self):
            return {"version": self._state_version}

        def load_state_dict(self, state):
            self._state_version = state["version"]

        def forward(self, x: _FakeTensor) -> _FakeTensor:
            raise NotImplementedError

        def __call__(self, x: _FakeTensor) -> _FakeTensor:
            return self.forward(x)

    class _FakeLinear(_FakeModule):
        def __init__(self, in_features: int, out_features: int):
            super().__init__()
            self.weight = np.ones((in_features, out_features), dtype=np.float32) * 0.1
            self.bias = np.arange(out_features, dtype=np.float32) * 0.05

        def forward(self, x: _FakeTensor) -> _FakeTensor:
            return _FakeTensor(x.data @ self.weight + self.bias, np.float32, x.device)

    class _FakeReLU(_FakeModule):
        def forward(self, x: _FakeTensor) -> _FakeTensor:
            return _FakeTensor(np.maximum(x.data, 0.0), np.float32, x.device)

    class _FakeSequential(_FakeModule):
        def __init__(self, *layers):
            super().__init__()
            self.layers = layers

        def forward(self, x: _FakeTensor) -> _FakeTensor:
            out = x
            for layer in self.layers:
                out = layer(out)
            return out

    class _FakeMSELoss:
        def __call__(self, pred: _FakeTensor, target: _FakeTensor) -> _FakeTensor:
            mse = np.mean((pred.data - target.data) ** 2, dtype=np.float32)
            return _FakeTensor(mse, np.float32, pred.device)

    class _FakeAdam:
        def __init__(self, params, lr: float):
            self.params = list(params)
            self.lr = lr

        def zero_grad(self, set_to_none: bool = False) -> None:
            records["zero_grad_calls"].append(set_to_none)

        def step(self) -> None:
            records["step_calls"] = int(records["step_calls"]) + 1

    fake_nn: Any = types.ModuleType("torch.nn")
    fake_nn.Module = _FakeModule
    fake_nn.Linear = _FakeLinear
    fake_nn.ReLU = _FakeReLU
    fake_nn.Sequential = _FakeSequential
    fake_nn.MSELoss = _FakeMSELoss
    fake_nn.utils = types.SimpleNamespace(
        clip_grad_norm_=lambda params, max_norm: records["clip_grad_calls"].append(max_norm)
    )

    fake_torch: Any = types.ModuleType("torch")
    fake_torch.nn = fake_nn
    fake_torch.float32 = np.float32
    fake_torch.int64 = np.int64
    fake_torch.long = np.int64
    fake_torch.cuda = types.SimpleNamespace(is_available=lambda: False)
    fake_torch.optim = types.SimpleNamespace(Adam=_FakeAdam)
    fake_torch.random = types.SimpleNamespace(
        fork_rng=lambda devices=None: contextlib.nullcontext()
    )
    fake_torch.no_grad = contextlib.nullcontext
    fake_torch.inference_mode = contextlib.nullcontext
    fake_torch.manual_seed = lambda seed: records["manual_seeds"].append(seed)
    fake_torch.device = lambda name: (records["devices"].append(name), name)[1]
    fake_torch.as_tensor = lambda data, dtype=np.float32, device="cpu": _FakeTensor(
        data, dtype=dtype, device=device
    )
    fake_torch.sigmoid = lambda x: _FakeTensor(1.0 / (1.0 + np.exp(-x.data)), np.float32, x.device)

    return fake_torch, fake_nn, records


def test_nhse_decider_torch_path_contract(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Valida o caminho PyTorch: device explícito, seed, action_dim, Double DQN e backend='torch'."""
    if nhse_decider_mod.TORCH_AVAILABLE:
        decider = nhse_decider_mod.NHSEDecider(
            nhse_engine=NHSEngine(N=6, kappa=0.5, seed=11),
            state_dim=6,
            action_dim=5,
            batch_size=4,
            update_target_every=2,
            seed=42,
            device="cpu",
        )
        assert decider.backend == "torch"
        assert str(decider.device) == "cpu"

        state = np.array([0.9, 0.5, 0.8, 1.5, 0.92, 1.35], dtype=np.float32)
        for _ in range(8):
            action = decider.act(state, epsilon=0.5)
            assert 0 <= action < 5
            decider.remember(state, action, 1.25, state, False)

        loss = decider.learn()
        assert np.isfinite(loss)
        assert decider.steps == 1

        os_v294 = CatedralOSv294(
            N=6, seed=42, device="cpu", ledger_path=str(tmp_path / "torch_real.jsonl")
        )
        entry = os_v294.step()
        assert entry["backend"] == "torch"
        return

    fake_torch, fake_nn, records = _build_fake_torch()
    monkeypatch.setitem(sys.modules, "torch", fake_torch)
    monkeypatch.setitem(sys.modules, "torch.nn", fake_nn)
    mod = importlib.reload(nhse_decider_mod)
    try:
        assert mod.TORCH_AVAILABLE is True
        decider = mod.NHSEDecider(
            nhse_engine=NHSEngine(N=6, kappa=0.5, seed=11),
            state_dim=6,
            action_dim=5,
            batch_size=4,
            update_target_every=1,
            seed=42,
            device="cpu",
        )
        assert decider.backend == "torch"
        assert decider.device == "cpu"
        assert records["devices"] == ["cpu"]
        assert records["manual_seeds"] == [42]

        state = np.array([0.9, 0.5, 0.8, 1.5, 0.92, 1.35], dtype=np.float32)
        greedy = decider.act(state, epsilon=0.0)
        assert greedy == 4  # maior viés no _FakeLinear de 5 saídas
        assert decider.q_net.training is False

        explored = [decider.act(state, epsilon=1.0) for _ in range(80)]
        assert all(0 <= a < 5 for a in explored)
        assert set(explored) == {0, 1, 2, 3, 4}

        for i in range(4):
            decider.remember(state, i, 1.25, state, False)

        loss = decider.learn()
        assert np.isfinite(loss)
        assert decider.steps == 1
        assert decider.q_net.training is True
        assert decider.target_net.training is False
        assert records["zero_grad_calls"] == [True]
        assert records["clip_grad_calls"] == [10.0]
        assert records["step_calls"] == 1
        assert records.get("backward_called") is True

        monkeypatch.setattr(
            "catedral_os.orchestration.v294.orchestrator.NHSEDecider",
            mod.NHSEDecider,
        )
        os_v294 = CatedralOSv294(
            N=6, seed=42, device="cpu", ledger_path=str(tmp_path / "torch_stub.jsonl")
        )
        entry = os_v294.step()
        assert entry["backend"] == "torch"
    finally:
        monkeypatch.undo()
        importlib.reload(nhse_decider_mod)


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
