"""Testes de contrato Roofline para ops/gpu/build_ocioso_agi_battery_v2.py.

Guardrail #1:
  tests/test_ops_gpu_roofline_contract.py::test_battery_v2_emits_roofline_within_8000_char_limit
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import lzma
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
V1_PATH = REPO_ROOT / "ops" / "gpu" / "build_ocioso_agi_battery.py"
V2_PATH = REPO_ROOT / "ops" / "gpu" / "build_ocioso_agi_battery_v2.py"

_spec = importlib.util.spec_from_file_location("build_ocioso_agi_battery_v2", V2_PATH)
assert _spec and _spec.loader
v2 = importlib.util.module_from_spec(_spec)
sys.modules["build_ocioso_agi_battery_v2"] = v2
_spec.loader.exec_module(v2)


FAKE_TORCH_MODULE = r'''
"""Shim deterministico de torch/CUDA para validar o microbenchmark Roofline sem GPU fisica."""
from __future__ import annotations

import os
import random
import struct
import time

__version__ = "2.4.1+fake-cuda"


class _DType:
    def __init__(self, name: str, itemsize: int) -> None:
        self.name = name
        self.itemsize = itemsize


float32 = _DType("float32", 4)
float16 = _DType("float16", 2)
bfloat16 = _DType("bfloat16", 2)

_FREE_BYTES = int(os.environ.get("FAKE_CUDA_FREE_BYTES", str(20 * 1024**3)))
_TOTAL_BYTES = int(os.environ.get("FAKE_CUDA_TOTAL_BYTES", str(24 * 1024**3)))
_MAX_BUDGET = int(_FREE_BYTES * 0.5)
_COPY_LOG_PATH = os.environ.get("FAKE_CUDA_COPY_LOG", "")
_SYNC_COUNT = 0
_COPY_CALLS: list[int] = []


def _record_copy(nbytes: int) -> None:
    _COPY_CALLS.append(nbytes)
    if _COPY_LOG_PATH:
        with open(_COPY_LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(f"{nbytes}\n")


class _Version:
    cuda = "12.4"


version = _Version()


class _Props:
    name = "NVIDIA GeForce RTX 3090 (Sim)"
    total_memory = _TOTAL_BYTES
    major = 8
    minor = 6
    multi_processor_count = 82


class _Cudnn:
    deterministic = False
    benchmark = False


class _Backends:
    cudnn = _Cudnn()


backends = _Backends()


class _Cuda:
    @staticmethod
    def is_available() -> bool:
        return True

    @staticmethod
    def get_device_properties(_idx: int = 0) -> _Props:
        return _Props()

    @staticmethod
    def mem_get_info(_idx: int = 0) -> tuple[int, int]:
        return (_FREE_BYTES, _TOTAL_BYTES)

    @staticmethod
    def synchronize() -> None:
        global _SYNC_COUNT
        _SYNC_COUNT += 1

    @staticmethod
    def empty_cache() -> None:
        return None

    @staticmethod
    def manual_seed_all(_seed: int) -> None:
        return None


cuda = _Cuda()


def device(name: str) -> str:
    return name


class Generator:
    def __init__(self, device: object = None) -> None:
        self.device = device
        self._seed = 0

    def manual_seed(self, seed: int) -> "Generator":
        self._seed = int(seed)
        return self


_RNG = random.Random(0)


def manual_seed(seed: int) -> None:
    _RNG.seed(int(seed))


class _NumpyProxy:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def tobytes(self) -> bytes:
        return self._data


class _Tensor:
    def __init__(self, shape: tuple[int, ...], dtype: _DType = float32, seed: int = 1) -> None:
        self.shape = tuple(shape)
        self.dtype = dtype
        self._seed = seed

    def element_size(self) -> int:
        return self.dtype.itemsize

    def size(self, dim: int = 0) -> int:
        return self.shape[dim]

    def fill_(self, _val: float) -> "_Tensor":
        return self

    def copy_(self, other: "_Tensor") -> "_Tensor":
        sz = other.shape[0] * other.element_size()
        if 2 * sz > _MAX_BUDGET:
            raise RuntimeError(f"OOM simulado: 2*{sz} excede budget {_MAX_BUDGET}")
        _record_copy(sz)
        # Simula ~800 GB/s (pequeno sleep proporcional)
        time.sleep(0.0005)
        return self

    def __matmul__(self, other: "_Tensor") -> "_Tensor":
        m = self.shape[0]
        n_col = other.shape[1] if len(other.shape) > 1 else 1
        # GEMM (4096x4096) leva ~2.2ms (~60 TFLOPs), GEMV (4096x1) leva ~0.05ms
        if n_col >= 1024:
            time.sleep(0.0022)
        else:
            time.sleep(0.00005)
        return _Tensor((m, n_col), dtype=self.dtype, seed=self._seed ^ other._seed)

    def __add__(self, _other: object) -> "_Tensor":
        return _Tensor(self.shape, dtype=self.dtype, seed=self._seed + 1)

    def __sub__(self, _other: object) -> "_Tensor":
        return _Tensor(self.shape, dtype=self.dtype, seed=self._seed + 2)

    def __mul__(self, _other: object) -> "_Tensor":
        return _Tensor(self.shape, dtype=self.dtype, seed=self._seed + 3)

    __rmul__ = __mul__

    def __pow__(self, _exp: object) -> "_Tensor":
        return _Tensor(self.shape, dtype=self.dtype, seed=self._seed + 4)

    def __eq__(self, _other: object) -> "_Tensor":  # type: ignore[override]
        return _Tensor((self.shape[0],), dtype=float32, seed=self._seed + 5)

    def __getitem__(self, idx: object) -> "_Tensor":
        n = len(idx) if isinstance(idx, list) else self.shape[0]
        return _Tensor((n, *self.shape[1:]), dtype=self.dtype, seed=self._seed)

    def argmax(self, dim: int = -1) -> "_Tensor":
        return _Tensor((self.shape[0],), dtype=float32, seed=self._seed + 7)

    def max(self, dim: int = -1) -> tuple["_Tensor", "_Tensor"]:
        return (
            _Tensor((self.shape[0],), dtype=float32, seed=self._seed + 8),
            _Tensor((self.shape[0],), dtype=float32, seed=self._seed + 9),
        )

    def float(self) -> "_Tensor":
        return self

    def sum(self, dim: int = -1) -> "_Tensor":
        return _Tensor((self.shape[0],), dtype=float32, seed=self._seed + 10)

    def mean(self) -> "_Tensor":
        return _Tensor((1,), dtype=float32, seed=self._seed + 11)

    def item(self) -> float:
        return 0.75

    def cpu(self) -> "_Tensor":
        return self

    def numpy(self) -> _NumpyProxy:
        return _NumpyProxy(struct.pack("<II", self._seed & 0xFFFFFFFF, self.shape[0]))

    def tolist(self) -> list[float]:
        n = min(self.shape[0], 16)
        return [0.8 if (i % 2 == 0) else 0.7 for i in range(n)]

    def backward(self) -> None:
        return None


def empty(*shape: int, device: object = None, dtype: _DType = float32) -> _Tensor:
    return _Tensor(shape, dtype=dtype, seed=17)


def randn(*shape: int, generator: Generator | None = None, device: object = None, dtype: _DType = float32) -> _Tensor:
    sd = generator._seed if generator is not None else _RNG.randint(1, 10**6)
    return _Tensor(shape, dtype=dtype, seed=sd)


def randperm(n: int, device: object = None) -> list[int]:
    return list(range(n))


def tanh(t: _Tensor) -> _Tensor:
    return t


class _NoGrad:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *args: object) -> None:
        return None


def no_grad() -> _NoGrad:
    return _NoGrad()


class _NN:
    class Module:
        def to(self, _dev: object) -> "_NN.Module":
            return self

        def parameters(self) -> list[object]:
            return []

        def eval(self) -> None:
            return None

        def __call__(self, x: _Tensor) -> _Tensor:
            return _Tensor((x.shape[0], 4), dtype=float32, seed=x._seed + 13)

    class Linear(Module):
        def __init__(self, in_f: int, out_f: int) -> None:
            self.in_f = in_f
            self.out_f = out_f

    class GELU(Module):
        pass

    class Sequential(Module):
        def __init__(self, *layers: object) -> None:
            self.layers = layers


class _Functional:
    @staticmethod
    def cross_entropy(_logits: _Tensor, _y: _Tensor) -> _Tensor:
        return _Tensor((1,), dtype=float32, seed=19)

    @staticmethod
    def softmax(x: _Tensor, dim: int = -1) -> _Tensor:
        return _Tensor(x.shape, dtype=float32, seed=x._seed + 21)

    @staticmethod
    def one_hot(y: _Tensor, num_classes: int = 4) -> _Tensor:
        return _Tensor((y.shape[0], num_classes), dtype=float32, seed=y._seed + 23)


class _Optim:
    class AdamW:
        def __init__(self, _params: object, lr: float = 1e-3) -> None:
            self.lr = lr

        def zero_grad(self, set_to_none: bool = True) -> None:
            return None

        def step(self) -> None:
            return None


nn = _NN()
nn.functional = _Functional()  # type: ignore[attr-defined]
optim = _Optim()
'''


def _run_v2_with_fake_cuda(free_bytes: int, total_bytes: int) -> tuple[dict[str, Any], list[int]]:
    src = v2.render_v2_source()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        pkg = tmp_path / "torch"
        pkg.mkdir()
        (pkg / "__init__.py").write_text(FAKE_TORCH_MODULE, encoding="utf-8")
        nn_pkg = pkg / "nn"
        nn_pkg.mkdir()
        (nn_pkg / "__init__.py").write_text(
            "from torch import nn as _nn\nLinear = _nn.Linear\nGELU = _nn.GELU\nSequential = _nn.Sequential\nfunctional = _nn.functional\n",
            encoding="utf-8",
        )
        (nn_pkg / "functional.py").write_text(
            "from torch import nn as _nn\ncross_entropy = _nn.functional.cross_entropy\nsoftmax = _nn.functional.softmax\none_hot = _nn.functional.one_hot\n",
            encoding="utf-8",
        )
        copy_log = tmp_path / "copies.log"
        env = os.environ.copy()
        env["PYTHONPATH"] = str(tmp_path) + (
            os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
        )
        env["FAKE_CUDA_FREE_BYTES"] = str(free_bytes)
        env["FAKE_CUDA_TOTAL_BYTES"] = str(total_bytes)
        env["FAKE_CUDA_COPY_LOG"] = str(copy_log)
        proc = subprocess.run(
            [sys.executable, "-c", src],
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
            env=env,
        )
        raw = (
            proc.stdout.split("ARKHE_BATTERY_V2_JSON_BEGIN", 1)[1]
            .split("ARKHE_BATTERY_V2_JSON_END", 1)[0]
            .strip()
        )
        data = v2.parse_strict_json(raw)
        expected_sha = data.pop("payload_sha256")
        canon = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode(
            "utf-8"
        )
        assert hashlib.sha256(canon).hexdigest() == expected_sha
        data["payload_sha256"] = expected_sha
        copies = (
            [
                int(line)
                for line in copy_log.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            if copy_log.exists()
            else []
        )
        return data, copies


def test_battery_v2_emits_roofline_within_8000_char_limit() -> None:
    """Guardrail #1: valida comando <= 8000 chars, emissao roofline completa e remocao da v1."""
    # Guardrail #2: fonte unica sob ops/gpu/ (v1 removida)
    assert not V1_PATH.exists(), "ops/gpu/build_ocioso_agi_battery.py (v1) deve ser removida"
    assert V2_PATH.is_file()

    # 1. Comando compactado dentro do limite de 8000 chars e sem segredos
    cmd = v2.build_command()
    assert len(cmd) <= v2.MAX_OCIOSO_CMD_LEN, f"len(cmd)={len(cmd)} > {v2.MAX_OCIOSO_CMD_LEN}"
    assert "oc_" not in cmd
    assert "apt-get" not in cmd
    assert "pip install" not in cmd

    # 2. Round-trip do payload compactado no comando emitido
    match = re.search(r"b64decode\('([A-Za-z0-9+/=]+)'\)", cmd)
    assert match is not None
    decoded_src = lzma.decompress(base64.b64decode(match.group(1))).decode("utf-8")
    compile(decoded_src, "<decoded_v2>", "exec")
    assert "ridge_point_flops_per_byte" in decoded_src

    # 3. Execucao local (CPU/sem torch) emite bloco roofline valido em modo skipped
    local_data = v2.run_local()
    v2.validate_roofline_payload(local_data["roofline"])
    assert local_data["roofline"]["schema_version"] == v2.ROOFLINE_SCHEMA_VERSION

    # 4. Execucao com CUDA simulado (20 GiB livres / 24 GiB totais) mede Roofline completo
    cuda_data, copies = _run_v2_with_fake_cuda(free_bytes=20 * 1024**3, total_bytes=24 * 1024**3)
    rf = cuda_data["roofline"]
    v2.validate_roofline_payload(rf)
    assert rf["status"] == "measured"
    assert rf["vram_safety"]["warmup_iters"] >= 3
    assert rf["vram_safety"]["measure_iters"] >= 10
    assert rf["ridge_point_flops_per_byte"] > 0.0
    assert rf["peak_bandwidth_gbps"] > 0.0
    assert rf["peak_compute_tflops"] > 0.0

    # GEMM (alta intensidade operacional) vs GEMV (baixa intensidade operacional)
    gemm = rf["kernels"]["gemm"]
    gemv = rf["kernels"]["gemv"]
    assert (
        gemm["operational_intensity_flops_per_byte"] > gemv["operational_intensity_flops_per_byte"]
    )
    assert gemm["classification"] == "compute_bound"
    assert gemv["classification"] == "memory_bound"

    # Cada tamanho D2D executado deve ter rodado warmup + measure copias (3 + 10 = 13)
    executed_sizes = len(rf["d2d_bandwidth_gbps"])
    assert executed_sizes >= 1
    assert len(copies) == executed_sizes * (
        rf["vram_safety"]["warmup_iters"] + rf["vram_safety"]["measure_iters"]
    )


def test_roofline_d2d_respects_free_vram_budget_and_skips_unsafe_sizes() -> None:
    """Com 10 GiB livres (budget 5 GiB), 2*4GiB=8GiB e 2*8GiB=16GiB devem ser pulados sem OOM."""
    data, copies = _run_v2_with_fake_cuda(free_bytes=10 * 1024**3, total_bytes=12 * 1024**3)
    rf = data["roofline"]
    v2.validate_roofline_payload(rf)
    assert rf["status"] == "measured"
    assert rf["vram_safety"]["skipped_sizes_gib"] == [4, 8]
    assert list(rf["d2d_bandwidth_gbps"].keys()) == ["1GiB"]
    assert all(2 * sz <= int(10 * 1024**3 * 0.5) for sz in copies)


def test_roofline_d2d_small_vram_uses_safe_mib_fallback() -> None:
    """Com 2 GiB livres (budget 1 GiB), pula [1, 4, 8] GiB e usa fallback seguro em MiB."""
    data, copies = _run_v2_with_fake_cuda(free_bytes=2 * 1024**3, total_bytes=4 * 1024**3)
    rf = data["roofline"]
    v2.validate_roofline_payload(rf)
    assert rf["status"] == "measured"
    assert rf["vram_safety"]["skipped_sizes_gib"] == [1, 4, 8]
    assert list(rf["d2d_bandwidth_gbps"].keys()) == ["256MiB"]
    assert all(2 * sz <= int(2 * 1024**3 * 0.5) for sz in copies)


def test_validate_roofline_payload_rejects_inconsistent_contract_fail_closed() -> None:
    """Validador fail-closed rejeita ridge point divergente, warmup=0 ou classificacao invertida."""
    valid = {
        "schema_version": v2.ROOFLINE_SCHEMA_VERSION,
        "status": "measured",
        "dtype": "fp16",
        "vram_safety": {
            "free_bytes_before": 10 * 1024**3,
            "total_bytes": 12 * 1024**3,
            "max_budget_fraction": 0.5,
            "warmup_iters": 3,
            "measure_iters": 10,
            "skipped_sizes_gib": [4, 8],
        },
        "d2d_bandwidth_gbps": {"1GiB": 800.0},
        "peak_bandwidth_gbps": 800.0,
        "peak_compute_tflops": 64.0,
        "ridge_point_flops_per_byte": 80.0,
        "kernels": {
            "gemm": {
                "shape": [4096, 4096, 4096],
                "dtype": "fp16",
                "flops": 137438953472.0,
                "bytes": 100663296,
                "operational_intensity_flops_per_byte": 1365.3333,
                "achieved_tflops": 64.0,
                "achieved_bandwidth_gbps": 46.87,
                "attainable_tflops": 64.0,
                "classification": "compute_bound",
            },
            "gemv": {
                "shape": [4096, 4096, 1],
                "dtype": "fp16",
                "flops": 33554432.0,
                "bytes": 33570816,
                "operational_intensity_flops_per_byte": 0.9995,
                "achieved_tflops": 0.78,
                "achieved_bandwidth_gbps": 780.0,
                "attainable_tflops": 0.7996,
                "classification": "memory_bound",
            },
        },
    }
    v2.validate_roofline_payload(valid)

    # 1. Ridge point divergente
    bad_ridge = json.loads(json.dumps(valid))
    bad_ridge["ridge_point_flops_per_byte"] = 999.0
    with pytest.raises(ValueError, match="ridge_point_flops_per_byte inconsistente"):
        v2.validate_roofline_payload(bad_ridge)

    # 2. Classificacao invertida no GEMV
    bad_cls = json.loads(json.dumps(valid))
    bad_cls["kernels"]["gemv"]["classification"] = "compute_bound"
    with pytest.raises(ValueError, match="classification divergente"):
        v2.validate_roofline_payload(bad_cls)

    # 3. Zero warmups
    bad_warmup = json.loads(json.dumps(valid))
    bad_warmup["vram_safety"]["warmup_iters"] = 0
    with pytest.raises(ValueError, match="warmup_iters"):
        v2.validate_roofline_payload(bad_warmup)

    # 4. Ausencia de GEMV
    missing_gemv = json.loads(json.dumps(valid))
    del missing_gemv["kernels"]["gemv"]
    with pytest.raises(ValueError, match="kernels.gemv ausente"):
        v2.validate_roofline_payload(missing_gemv)
