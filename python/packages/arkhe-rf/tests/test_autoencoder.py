"""Testes do autoencoder multi-modal e detecção de anomalias."""

import threading
from collections.abc import Callable, Generator
from contextlib import AbstractContextManager, contextmanager

import numpy as np
import pytest

from arkhe_rf import TORCH_OK
from arkhe_rf.autoencoder import anomaly_event

if not TORCH_OK:
    pytest.skip("PyTorch não disponível (extra 'ml')", allow_module_level=True)

import torch  # noqa: E402

from arkhe_rf.autoencoder import (  # noqa: E402
    MultiModalAutoencoder,
    ReconstructionAnomalyDetector,
    train_autoencoder,
)


class _SyncDebugArbiter:
    """Arbitra `torch.cuda.set_sync_debug_mode` com pilha por thread e guarda host-sync.

    Reutiliza o padrão de `DeepInfer-main/tests/test_cuda_sync_guards.py`:
    - `allow` em qualquer thread prevalece (`"default"`).
    - Caso contrário, qualquer `forbid` ativa `"error"`.
    - Ao encerrar todas as pilhas, restaura o baseline original.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stacks: dict[int, list[str]] = {}
        self._baseline: int | str = "default"
        self._enforcing = False
        self._orig_item: Callable | None = None
        self._orig_numpy: Callable | None = None

    @contextmanager
    def scope(self, intent: str) -> Generator[None, None, None]:
        tid = threading.get_ident()
        with self._lock:
            if not self._stacks:
                self._baseline = self._get_cuda_mode()
                self._install_host_sync_hooks()
            self._stacks.setdefault(tid, []).append(intent)
            self._apply()
        try:
            yield
        finally:
            with self._lock:
                stack = self._stacks[tid]
                stack.pop()
                if not stack:
                    del self._stacks[tid]
                self._apply()
                if not self._stacks:
                    self._uninstall_host_sync_hooks()

    def _get_cuda_mode(self) -> int | str:
        try:
            return torch.cuda.get_sync_debug_mode()
        except (RuntimeError, AssertionError):
            if torch.cuda.is_available():
                raise
            return "default"

    def _set_cuda_mode(self, mode: int | str) -> None:
        try:
            torch.cuda.set_sync_debug_mode(mode)
        except (RuntimeError, AssertionError):
            if torch.cuda.is_available():
                raise

    def _install_host_sync_hooks(self) -> None:
        if self._orig_item is not None:
            return
        arbiter = self
        orig_item = torch.Tensor.item
        orig_numpy = torch.Tensor.numpy
        self._orig_item = orig_item
        self._orig_numpy = orig_numpy

        def _guarded_item(tensor_self, *args, **kwargs):
            if arbiter._enforcing:
                raise RuntimeError(
                    "Sincronização CUDA implícita proibida: Tensor.item() chamado dentro de forbid_cuda_sync()"
                )
            return orig_item(tensor_self, *args, **kwargs)

        def _guarded_numpy(tensor_self, *args, **kwargs):
            if arbiter._enforcing:
                raise RuntimeError(
                    "Sincronização CUDA implícita proibida: Tensor.numpy() chamado dentro de forbid_cuda_sync()"
                )
            return orig_numpy(tensor_self, *args, **kwargs)

        torch.Tensor.item = _guarded_item  # type: ignore[method-assign]
        torch.Tensor.numpy = _guarded_numpy  # type: ignore[method-assign]

    def _uninstall_host_sync_hooks(self) -> None:
        if self._orig_item is None or self._orig_numpy is None:
            return
        torch.Tensor.item = self._orig_item  # type: ignore[method-assign]
        torch.Tensor.numpy = self._orig_numpy  # type: ignore[method-assign]
        self._orig_item = None
        self._orig_numpy = None

    def _apply(self) -> None:
        tops = [s[-1] for s in self._stacks.values()]
        if not tops:
            mode: int | str = self._baseline
            self._enforcing = False
        elif "allow" in tops:
            mode = "default"
            self._enforcing = False
        else:
            mode = "error"
            self._enforcing = True
        self._set_cuda_mode(mode)


_sync_debug_arbiter = _SyncDebugArbiter()


def forbid_cuda_sync() -> AbstractContextManager[None]:
    """Proíbe sincronizações CUDA implícitas no escopo atual."""
    return _sync_debug_arbiter.scope("forbid")


def allow_cuda_sync() -> AbstractContextManager[None]:
    """Suspende temporariamente `forbid_cuda_sync` para sincronizações legítimas."""
    return _sync_debug_arbiter.scope("allow")


@pytest.fixture
def cuda_sync_guard() -> Generator[Callable[[], AbstractContextManager[None]], None, None]:
    """Fixture pytest que fornece o context manager `forbid_cuda_sync`."""
    assert not _sync_debug_arbiter._stacks, "estado residual no árbitro de sync CUDA de teste anterior"
    yield forbid_cuda_sync
    assert not _sync_debug_arbiter._stacks, "escopo de sync CUDA não foi encerrado ao final do teste"


def _normal_batch(n, rf_dim=68, elf_dim=20, seed=0):
    rng = np.random.default_rng(seed)
    rf = rng.standard_normal((n, rf_dim))
    elf = 0.3 * rng.standard_normal((n, elf_dim))
    return rf, elf


def test_forward_shapes():
    model = MultiModalAutoencoder()
    rf = torch.randn(8, 68)
    elf = torch.randn(8, 20)
    rf_out, elf_out = model(rf, elf)
    assert tuple(rf_out.shape) == (8, 68)
    assert tuple(elf_out.shape) == (8, 20)
    assert tuple(model.encode(rf, elf).shape) == (8, model.latent_dim)


def test_training_reduces_loss():
    N = 96
    rf, elf = _normal_batch(N)
    t_rf = torch.from_numpy(rf.astype(np.float32))
    t_elf = torch.from_numpy(elf.astype(np.float32))
    model = MultiModalAutoencoder()
    first = float(model.reconstruction_loss(t_rf, t_elf).item())
    history = train_autoencoder(model, rf, elf, epochs=120, batch_size=24, lr=1e-3)
    last = history[max(history)]
    assert last < first * 0.6
    assert len(history) == 120


def test_detector_calibrates_on_normal():
    rf, elf = _normal_batch(160, seed=1)
    det = ReconstructionAnomalyDetector(sigma=3.0)
    det.fit(rf, elf, epochs=120, batch_size=24)
    assert det.fitted_
    # Novo lote da mesma distribuição: pouquíssimas anomalias espúrias.
    rf2, elf2 = _normal_batch(160, seed=2)
    res = det.detect(rf2, elf2)
    rate = float(res["is_anomaly"].mean())
    assert rate < 0.10


def test_detector_raises_before_fit():
    det = ReconstructionAnomalyDetector()
    rf, elf = _normal_batch(4)
    with pytest.raises(RuntimeError):
        det.detect(rf, elf)


def test_outlier_is_flagged():
    rf, elf = _normal_batch(120, seed=3)
    det = ReconstructionAnomalyDetector(sigma=2.0)
    det.fit(rf, elf, epochs=100, batch_size=24)
    # Injeta desvio forte num componente — deve ultrapassar μ+2σ.
    outlier_rf = rf[:1].copy()
    outlier_rf[:, 0:20] += 30.0
    outlier_elf = elf[:1].copy()
    res_out = det.detect(outlier_rf, outlier_elf)
    assert res_out["is_anomaly"][0]

    res_n = det.detect(rf[:1], elf[:1])
    assert not res_n["is_anomaly"][0]


def test_anomaly_event_schema_and_list():
    det = ReconstructionAnomalyDetector(sigma=3.0)
    rf, elf = _normal_batch(60, seed=5)
    det.fit(rf, elf, epochs=60, batch_size=16)
    events = det.to_arkhe_event(rf[:3], elf[:3], timestamps=np.arange(3) + 1_700_000_000.0)
    assert len(events) == 3
    ev = events[0]
    assert ev["kind"] == "TEMPORAL_ANOMALY"
    assert ev["channels"] == ["RF", "ELF"]
    ev2 = anomaly_event(total_err=0.9, threshold=0.5, sigma=3.0, ts=2.0)
    assert ev2["exceeds_by_sigma"] > 0.0


def test_forward_and_train_forbid_implicit_cuda_sync(cuda_sync_guard, monkeypatch):
    """Garante zero `.item()`/`.numpy()` síncronos em forward, perda e laço de treino."""
    model = MultiModalAutoencoder()
    rf, elf = _normal_batch(32, seed=7)
    t_rf = torch.from_numpy(rf.astype(np.float32))
    t_elf = torch.from_numpy(elf.astype(np.float32))

    # Controle negativo: o guarda deve rejeitar chamadas síncronas explícitas.
    with cuda_sync_guard():
        with pytest.raises(RuntimeError, match="Sincronização CUDA implícita proibida"):
            _ = torch.tensor(1.0).item()
        with pytest.raises(RuntimeError, match="Sincronização CUDA implícita proibida"):
            _ = torch.tensor([1.0]).numpy()

    model.eval()
    with cuda_sync_guard(), torch.no_grad():
        rf_out, elf_out = model(t_rf, t_elf)
        loss = model.reconstruction_loss(t_rf, t_elf)
        _, _, tot = model.reconstruction_error(t_rf, t_elf)
    assert rf_out.shape == (32, 68)
    assert elf_out.shape == (32, 20)
    assert loss.ndim == 0
    assert tot.shape == (32,)

    # `Adam.step()` em CPU lê seu contador interno `step_t` em CPU; autorizamos
    # apenas o passo interno do otimizador enquanto mantemos o guarda ativo em
    # todo o laço de `train_autoencoder` (rejeitando `.item()`/`.numpy()`).
    orig_step = torch.optim.Adam.step

    def _allowed_adam_step(opt_self, *args, **kwargs):
        with allow_cuda_sync():
            return orig_step(opt_self, *args, **kwargs)

    monkeypatch.setattr(torch.optim.Adam, "step", _allowed_adam_step)

    with cuda_sync_guard():
        history = train_autoencoder(model, t_rf, t_elf, epochs=3, batch_size=8, lr=1e-3, seed=0)
    assert len(history) == 3
    assert model.training


def test_detector_preserves_global_numpy_rng_and_toggles_train_eval(monkeypatch):
    """Detector não muta `np.random.seed` global, evita `.cpu().numpy()` em `fit()` e alterna train/eval."""
    np.random.seed(12345)
    expected_next = np.random.random(4)

    np.random.seed(12345)
    det = ReconstructionAnomalyDetector(sigma=3.0, seed=0)
    rf, elf = _normal_batch(40, seed=11)

    observed_inputs: list[tuple[type, type]] = []
    real_train = train_autoencoder

    def _spy_train(model, tr_rf, tr_elf, *args, **kwargs):
        observed_inputs.append((type(tr_rf), type(tr_elf)))
        return real_train(model, tr_rf, tr_elf, *args, **kwargs)

    import arkhe_rf.autoencoder as ae_mod

    monkeypatch.setattr(ae_mod, "train_autoencoder", _spy_train)
    det.fit(rf, elf, epochs=5, batch_size=16)

    # `fit()` passou tensores diretamente sem roundtrip `.cpu().numpy()`.
    assert observed_inputs == [(torch.Tensor, torch.Tensor)]
    # Após validação/calibração, o modelo termina em modo eval().
    assert not det.model.training

    # Estado global do RNG NumPy preservado após __init__ + fit().
    actual_next = np.random.random(4)
    np.testing.assert_array_equal(actual_next, expected_next)

    det.detect(rf[:4], elf[:4])
    assert not det.model.training


def test_train_autoencoder_does_not_transfer_per_minibatch(monkeypatch):
    """`train_autoencoder` com tensores no device não chama `.to()` por minilote."""
    model = MultiModalAutoencoder()
    rf, elf = _normal_batch(32, seed=9)
    t_rf = torch.from_numpy(rf.astype(np.float32))
    t_elf = torch.from_numpy(elf.astype(np.float32))

    to_calls = 0
    orig_to = torch.Tensor.to

    def _counting_to(self, *args, **kwargs):
        nonlocal to_calls
        to_calls += 1
        return orig_to(self, *args, **kwargs)

    monkeypatch.setattr(torch.Tensor, "to", _counting_to)
    history = train_autoencoder(model, t_rf, t_elf, epochs=4, batch_size=8, lr=1e-3, seed=0)
    assert len(history) == 4
    assert to_calls == 0


def test_cuda_sync_guard_nesting_and_baseline_restore(monkeypatch):
    """Valida aninhamento `forbid_cuda_sync`/`allow_cuda_sync` e restauração do baseline."""
    assert not _sync_debug_arbiter._stacks
    state = {"mode": "warn"}
    monkeypatch.setattr(torch.cuda, "set_sync_debug_mode", lambda m: state.__setitem__("mode", m))
    monkeypatch.setattr(torch.cuda, "get_sync_debug_mode", lambda: state["mode"])

    with forbid_cuda_sync():
        assert state["mode"] == "error"
        with allow_cuda_sync():
            assert state["mode"] == "default"
            assert torch.tensor(5.0).item() == 5.0
        assert state["mode"] == "error"
    assert state["mode"] == "warn"


def test_autoencoder_toggles_train_eval_without_global_rng_mutation():
    """Garante alternância explícita train()/eval(), entrada Tensor direta e RNG global intacto."""
    np.random.seed(12345)
    state_before = np.random.get_state()

    rf, elf = _normal_batch(48, seed=7)
    det = ReconstructionAnomalyDetector(sigma=3.0, seed=42)

    observed_modes: list[bool] = []
    orig_forward = det.model.forward

    def _recording_forward(rf_in, elf_in):
        observed_modes.append(det.model.training)
        return orig_forward(rf_in, elf_in)

    det.model.forward = _recording_forward  # type: ignore[method-assign]

    # Inicia em eval() para provar que fit/train_autoencoder alterna para train()
    det.model.eval()
    det.fit(rf, elf, epochs=5, batch_size=16)
    assert True in observed_modes
    assert observed_modes[-1] is False
    assert det.model.training is False

    # Força train() antes de detect() para provar que a pontuação alterna para eval()
    observed_modes.clear()
    det.model.train()
    det.detect(rf[:4], elf[:4])
    assert observed_modes == [False]
    assert det.model.training is False

    # train_autoencoder aceita tensores já padronizados no device sem mutar RNG global
    t_rf = torch.from_numpy(rf.astype(np.float32))
    t_elf = torch.from_numpy(elf.astype(np.float32))
    model = MultiModalAutoencoder()
    model.eval()
    history = train_autoencoder(
        model,
        t_rf,
        t_elf,
        epochs=3,
        batch_size=16,
        lr=1e-3,
        rng=np.random.default_rng(99),
    )
    assert len(history) == 3
    assert model.training is True

    state_after = np.random.get_state()
    assert state_before[0] == state_after[0]
    assert np.array_equal(state_before[1], state_after[1])
    assert state_before[2:] == state_after[2:]
