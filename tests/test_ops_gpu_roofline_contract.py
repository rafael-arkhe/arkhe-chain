"""Testes de contrato (CPU-only) para o microbenchmark Roofline em ops/gpu/build_ocioso_agi_battery.py.

Valida sem exigir GPU ou PyTorch:
1. Formula de intensidade operacional (FLOPs/byte), ridge_point e classificacao
   memory_bound (GEMV / tall-skinny) vs compute_bound (GEMM quadrado).
2. Protecao fail-closed contra divisao por zero, entradas nao finitas e OOM no buffer D2D.
3. Dimensionamento seguro do buffer D2D: min(512 MiB, 10% da VRAM livre).
4. Compilacao, limite de tamanho do comando Ocioso (<= 8000 chars) e execucao da
   secao Roofline em BATTERY_SOURCE via mock sintetico de CUDA Events.
"""

from __future__ import annotations

import hashlib
import io
import json
import math
import sys
import types
from contextlib import redirect_stdout
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ops.gpu import build_ocioso_agi_battery as battery  # noqa: E402


def test_roofline_classifies_gemv_and_gemm_regimes() -> None:
    """Valida intensidade operacional, ridge_point, regimes GEMV vs GEMM e protecoes."""
    peak_tflops = 142.0  # ex.: RTX 3090 FP16 Tensor Core
    peak_bandwidth_gbps = 936.0  # ex.: RTX 3090 GDDR6X
    expected_ridge = (peak_tflops * 1e3) / peak_bandwidth_gbps

    # 1. GEMV / tall-skinny (M=1, K=4096, N=4096, FP16 -> 2 bytes/elem): OI ~ 2 / 2 = 1.0 FLOP/byte
    m_v, k_v, n_v, bpe = 1, 4096, 4096, 2
    gemv_flops = 2.0 * m_v * k_v * n_v
    gemv_bytes = (m_v * k_v + k_v * n_v + m_v * n_v) * bpe
    gemv = battery.compute_roofline_classification(
        flops=gemv_flops,
        bytes_moved=gemv_bytes,
        elapsed_s=0.00004,
        peak_tflops=peak_tflops,
        peak_bandwidth_gbps=peak_bandwidth_gbps,
    )
    assert math.isclose(gemv["ridge_point_flops_per_byte"], expected_ridge, rel_tol=1e-9)
    assert math.isclose(
        gemv["operational_intensity_flops_per_byte"], gemv_flops / gemv_bytes, rel_tol=1e-9
    )
    assert 0.9 < gemv["operational_intensity_flops_per_byte"] < 1.1
    assert gemv["regime"] == "memory_bound"
    assert gemv["peak_tflops"] == peak_tflops
    assert gemv["peak_bandwidth_gbps"] == peak_bandwidth_gbps

    # 2. GEMM quadrado (N=4096, FP16 -> 2 bytes/elem): OI = 2*N / (3*2) = 1365.33 FLOPs/byte
    n_sq = 4096
    gemm_flops = 2.0 * (n_sq**3)
    gemm_bytes = 3.0 * (n_sq**2) * bpe
    gemm = battery.compute_roofline_classification(
        flops=gemm_flops,
        bytes_moved=gemm_bytes,
        elapsed_s=0.001,
        peak_tflops=peak_tflops,
        peak_bandwidth_gbps=peak_bandwidth_gbps,
    )
    assert math.isclose(gemm["ridge_point_flops_per_byte"], expected_ridge, rel_tol=1e-9)
    assert math.isclose(
        gemm["operational_intensity_flops_per_byte"], (2.0 * n_sq) / (3.0 * bpe), rel_tol=1e-9
    )
    assert gemm["operational_intensity_flops_per_byte"] > gemm["ridge_point_flops_per_byte"]
    assert gemm["regime"] == "compute_bound"

    # 3. Protecao contra divisao por zero e valores nao finitos/negativos
    invalid_cases = [
        (0.0, 1024.0, 0.001, peak_tflops, peak_bandwidth_gbps),
        (1024.0, 0.0, 0.001, peak_tflops, peak_bandwidth_gbps),
        (1024.0, 1024.0, 0.0, peak_tflops, peak_bandwidth_gbps),
        (1024.0, 1024.0, 0.001, 0.0, peak_bandwidth_gbps),
        (1024.0, 1024.0, 0.001, peak_tflops, 0.0),
        (1024.0, 1024.0, -1e-3, peak_tflops, peak_bandwidth_gbps),
        (float("nan"), 1024.0, 0.001, peak_tflops, peak_bandwidth_gbps),
        (1024.0, 1024.0, 0.001, float("inf"), peak_bandwidth_gbps),
        (True, 1024.0, 0.001, peak_tflops, peak_bandwidth_gbps),
    ]
    for args in invalid_cases:
        with pytest.raises(ValueError):
            battery.compute_roofline_classification(*args)

    # 4. Protecao contra OOM no dimensionamento do buffer D2D
    assert battery.compute_d2d_buffer_bytes(8 * 1024**3) == 512 * 1024**2
    assert battery.compute_d2d_buffer_bytes(16 * 1024**3) == 512 * 1024**2
    assert battery.compute_d2d_buffer_bytes(2 * 1024**3) == (int(2 * 1024**3 * 0.10) // 4) * 4
    with pytest.raises(ValueError):
        battery.compute_d2d_buffer_bytes(0)
    with pytest.raises(ValueError):
        battery.compute_d2d_buffer_bytes(-1024)
    with pytest.raises(ValueError):
        battery.compute_d2d_buffer_bytes(16)  # 10% = 1 byte < element_size_bytes (4)


def test_battery_command_replaces_old_d2d_block_and_fits_limit() -> None:
    """Confirma substituicao in-place de vram_d2d_bandwidth_gbps e limite <= 8000 chars."""
    assert "vram_d2d_bandwidth_gbps" not in battery.BATTERY_SOURCE
    assert "torch.cuda.Event(enable_timing=True)" in battery.BATTERY_SOURCE
    assert "torch.cuda.mem_get_info" in battery.BATTERY_SOURCE
    assert battery.D2D_WARMUP_ITERS >= 5
    assert battery.D2D_MEASURE_ITERS >= 20

    cmd = battery.build_command()
    assert len(cmd) <= battery.MAX_OCIOSO_CMD_LEN


def test_battery_source_emits_roofline_json_with_mock_cuda(monkeypatch: pytest.MonkeyPatch) -> None:
    """Executa BATTERY_SOURCE com mock sintetico de CUDA para validar fluxo completo e SHA-256."""
    d2d_copies = 0
    event_pairs = 0
    free_vram_8gib = 8 * (1024**3)

    class _FakeTensor:
        def __init__(self, shape: tuple[int, ...], dtype: str = "fp32") -> None:
            self.shape = shape
            self.dtype = dtype

        def fill_(self, _val: float) -> _FakeTensor:
            return self

        def copy_(self, _src: _FakeTensor) -> _FakeTensor:
            nonlocal d2d_copies
            d2d_copies += 1
            return self

        def __matmul__(self, other: _FakeTensor) -> _FakeTensor:
            return _FakeTensor((self.shape[0], other.shape[1]), dtype=self.dtype)

        def __add__(self, _other: object) -> _FakeTensor:
            return self

        def __rmul__(self, _other: object) -> _FakeTensor:
            return self

        def __sub__(self, _other: object) -> _FakeTensor:
            return self

        def __eq__(self, _other: object) -> _FakeTensor:  # type: ignore[override]
            return self

        def float(self) -> _FakeTensor:
            return self

        def mean(self) -> _FakeTensor:
            return self

        def item(self) -> float:
            return 0.75

        def cpu(self) -> _FakeTensor:
            return self

        def numpy(self) -> _FakeTensor:
            return self

        def tobytes(self) -> bytes:
            return b"deterministic-mock"

        def tolist(self) -> list[float]:
            return [0.75, 0.75]

        def argmax(self, dim: int = -1) -> _FakeTensor:
            return self

        def max(self, dim: int = -1) -> tuple[_FakeTensor, _FakeTensor]:
            return self, self

        def size(self, dim: int) -> int:
            return self.shape[dim]

        def __getitem__(self, _idx: object) -> _FakeTensor:
            return self

        def backward(self) -> None:
            return None

    class _FakeEvent:
        def __init__(self, enable_timing: bool = False) -> None:
            assert enable_timing is True
            self.recorded = False

        def record(self) -> None:
            self.recorded = True

        def synchronize(self) -> None:
            return None

        def elapsed_time(self, end: _FakeEvent) -> float:
            nonlocal event_pairs
            assert self.recorded and end.recorded
            event_pairs += 1
            return 1.25  # ms

    class _FakeGenerator:
        def __init__(self, device: object = None) -> None:
            self.device = device

        def manual_seed(self, _seed: int) -> _FakeGenerator:
            return self

    class _FakeNoGrad:
        def __enter__(self) -> None:
            return None

        def __exit__(self, *_exc: object) -> None:
            return None

    fake_torch = types.ModuleType("torch")
    fake_torch.__version__ = "2.4.1+mock"
    fake_torch.float32 = "fp32"
    fake_torch.float16 = "fp16"
    fake_torch.bfloat16 = "bf16"
    fake_torch.device = lambda name: name
    fake_torch.manual_seed = lambda _s: None
    fake_torch.Generator = _FakeGenerator
    fake_torch.no_grad = _FakeNoGrad
    fake_torch.empty = lambda *shape, device=None, dtype="fp32": _FakeTensor(shape, dtype)
    fake_torch.randn = lambda *shape, generator=None, device=None, dtype="fp32": _FakeTensor(
        shape, dtype
    )
    fake_torch.tanh = lambda t: t
    fake_torch.randperm = lambda n, device=None: list(range(min(n, 128)))

    fake_cuda = types.SimpleNamespace(
        is_available=lambda: True,
        get_device_properties=lambda _idx: types.SimpleNamespace(
            name="Mock RTX 3090 8GiB-free",
            total_memory=16 * (1024**3),
            major=8,
            minor=6,
            multi_processor_count=82,
        ),
        mem_get_info=lambda _idx: (free_vram_8gib, 16 * (1024**3)),
        Event=_FakeEvent,
        synchronize=lambda: None,
        empty_cache=lambda: None,
        manual_seed_all=lambda _s: None,
    )
    fake_torch.cuda = fake_cuda
    fake_torch.version = types.SimpleNamespace(cuda="12.4")
    fake_torch.backends = types.SimpleNamespace(
        cudnn=types.SimpleNamespace(deterministic=False, benchmark=True)
    )

    class _FakeModule:
        def __init__(self, *_args: object, **_kwargs: object) -> None:
            pass

        def to(self, _dev: object) -> _FakeModule:
            return self

        def eval(self) -> _FakeModule:
            return self

        def parameters(self) -> list[object]:
            return []

        def __call__(self, x: _FakeTensor) -> _FakeTensor:
            return x

    class _FakeOpt:
        def __init__(self, *_args: object, **_kwargs: object) -> None:
            pass

        def zero_grad(self, set_to_none: bool = True) -> None:
            return None

        def step(self) -> None:
            return None

    fake_nn = types.ModuleType("torch.nn")
    fake_nn.Sequential = _FakeModule
    fake_nn.Linear = _FakeModule
    fake_nn.GELU = _FakeModule
    fake_functional = types.ModuleType("torch.nn.functional")
    fake_functional.cross_entropy = lambda _a, _b: _FakeTensor((1,))
    fake_functional.softmax = lambda x, dim=-1: x
    fake_nn.functional = fake_functional
    fake_torch.nn = fake_nn
    fake_torch.optim = types.SimpleNamespace(AdamW=_FakeOpt)

    monkeypatch.setitem(sys.modules, "torch", fake_torch)
    monkeypatch.setitem(sys.modules, "torch.nn", fake_nn)
    monkeypatch.setitem(sys.modules, "torch.nn.functional", fake_functional)

    buf = io.StringIO()
    with redirect_stdout(buf):
        exec(compile(battery.BATTERY_SOURCE, "<mock_battery>", "exec"), {})

    raw = (
        buf.getvalue()
        .split("ARKHE_BATTERY_JSON_BEGIN", 1)[1]
        .split("ARKHE_BATTERY_JSON_END", 1)[0]
        .strip()
    )
    data = battery.parse_strict_json(raw)

    expected_sha = data.pop("payload_sha256")
    canon = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    assert hashlib.sha256(canon).hexdigest() == expected_sha

    assert "vram_d2d_bandwidth_gbps" not in data
    assert d2d_copies == battery.D2D_WARMUP_ITERS + battery.D2D_MEASURE_ITERS
    assert event_pairs >= battery.D2D_MEASURE_ITERS

    roofline = data["roofline"]
    assert roofline["d2d_benchmark"]["buffer_bytes"] == 512 * (1024**2)
    assert roofline["d2d_benchmark"]["warmup_iters"] >= 5
    assert roofline["d2d_benchmark"]["measure_iters"] >= 20
    assert math.isclose(
        roofline["ridge_point_flops_per_byte"],
        (roofline["peak_tflops"] * 1e3) / roofline["peak_bandwidth_gbps"],
        rel_tol=1e-9,
    )
    assert roofline["points"]["gemm_square"]["regime"] == "compute_bound"
    assert roofline["points"]["gemv_tall_skinny"]["regime"] == "memory_bound"
