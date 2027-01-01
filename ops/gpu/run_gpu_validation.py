"""Runner fail-closed e autocontido (stdlib) para validacao do arkhe-chain em GPU alugada.

Modos:
  - dry-run:       valida manifesto, hardware probe e integridade do pacote sem exigir GPU nem modelo real.
  - probe:         coleta inventario de hardware (nvidia-smi, CPU, memoria, disco, runtimes Python, toolchain CUDA/Triton/Nsight).
  - run:           exige GPU NVIDIA disponivel, VRAM minima do manifesto e modelo com SHA-256 exato;
                   emite pacote de evidencias com MANIFEST.sha256 e capability_demonstrated=false.
  - profile:       executa profiling deterministico fail-closed com NVIDIA Nsight (ncu e nsys),
                   emitindo nsight-profile.json (arkhe-nsight-profile/v1) e artefatos .ncu-rep/.nsys-rep
                   cobertos por MANIFEST.sha256.
  - kernel-parity: executa a suite de paridade de kernels Stage 2 (arkhe-gpu-kernel-parity/v1)
                   e valida registros de forma fail-closed contra referencia CPU/PyTorch.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.metadata
import importlib.util
import io
import json
import math
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar

REPO_ROOT = Path(__file__).resolve().parents[2]
_GPU_OPS_DIR = str(Path(__file__).resolve().parent)
if _GPU_OPS_DIR not in sys.path:
    sys.path.insert(0, _GPU_OPS_DIR)
_SCRIPTS_DIR = str(REPO_ROOT / "scripts")
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from path_confinement import PathConfinementError, resolve_confined_path  # noqa: E402
from verify_federation_contract import (  # noqa: E402
    STRICT_JSON_REASON_NON_FINITE,
    StrictJsonF01Error,
    loads_strict_json,
)

_ssot_is_strict_sha256_hex: Callable[..., bool] | None = None
try:
    from arkhe_runtime.f01_jcs_core import (
        is_strict_sha256_hex as _imported_is_strict_sha256_hex,
    )
except (
    ImportError
):  # pragma: no cover - fallback stdlib para execucoes isoladas (ex.: Dockerfile.gpu)
    pass
else:
    _ssot_is_strict_sha256_hex = _imported_is_strict_sha256_hex

_STRICT_HEX_LOWER_CHARS: frozenset[str] = frozenset("0123456789abcdef")

ALLOWED_MODES = ("dry-run", "probe", "run", "profile", "kernel-parity")
CUDA_KERNEL_PATH = Path(__file__).resolve().parent / "kernels" / "tiled_matmul.cu"
TRITON_MATMUL_PATH = Path(__file__).resolve().parent / "kernels" / "triton_matmul.py"
ALLOWED_KERNEL_BACKENDS = ("cuda", "triton", "cpu-ref")
ALLOWED_REFERENCE_BACKENDS = ("cpu-ref", "torch", "cuda")
KERNEL_PARITY_SCHEMA = "arkhe-gpu-kernel-parity/v1"
REQUIRED_KERNEL_PARITY_RECORD_KEYS = (
    "schema",
    "authority",
    "capability_demonstrated",
    "agi_established",
    "backend",
    "M",
    "N",
    "K",
    "tile_m",
    "tile_n",
    "tile_k",
    "shared_mem_bytes",
    "atol",
    "rtol",
    "max_abs_err",
    "tflops",
    "gb_s",
    "verified",
)
ALLOWED_KERNEL_PARITY_RECORD_KEYS = frozenset(
    (
        *REQUIRED_KERNEL_PARITY_RECORD_KEYS,
        "reference_backend",
        "latency_ms",
        "kernel_sha256",
        "autotune_config",
        "cuda_comparison",
    )
)
REQUIRED_AUTOTUNE_CONFIG_KEYS = frozenset(
    (
        "BLOCK_SIZE_M",
        "BLOCK_SIZE_N",
        "BLOCK_SIZE_K",
        "GROUP_SIZE_M",
        "num_stages",
        "num_warps",
    )
)
REQUIRED_MANIFEST_KEYS = (
    "schema",
    "authority",
    "run_profile",
    "expected_weights_sha256",
    "min_gpu_vram_mb",
    "budget",
    "seed",
    "temperature",
    "benchmarks",
    "epistemic_limits",
)
ALLOWED_MANIFEST_KEYS = frozenset((*REQUIRED_MANIFEST_KEYS, "model_pin_ref"))
ALLOWED_BUDGET_KEYS = frozenset(
    (
        "max_tokens",
        "output_cap",
        "max_wall_clock_seconds",
        "max_tool_calls",
    )
)
ALLOWED_EPISTEMIC_LIMITS_KEYS = frozenset(
    (
        "capability_demonstrated",
        "agi_established",
        "requires_independent_external_review",
    )
)
NSIGHT_PROFILE_SCHEMA = "arkhe-nsight-profile/v1"
REQUIRED_NSIGHT_METRICS = (
    "sm_occupancy_pct",
    "dram_throughput_pct",
    "achieved_tflops",
    "warp_stall_long_scoreboard_pct",
    "kernel_launch_overhead_us",
)
PERCENT_NSIGHT_METRICS = frozenset(
    (
        "sm_occupancy_pct",
        "dram_throughput_pct",
        "warp_stall_long_scoreboard_pct",
        "sm_throughput_pct",
    )
)
OPTIONAL_NSIGHT_METRICS = frozenset(
    (
        "ffma_per_cycle",
        "sm_clock_hz",
        "sm_throughput_pct",
    )
)
ALLOWED_NSIGHT_METRICS = frozenset((*REQUIRED_NSIGHT_METRICS, *OPTIONAL_NSIGHT_METRICS))
REQUIRED_NSIGHT_PROFILE_KEYS = (
    "schema",
    "authority",
    "capability_demonstrated",
    "agi_established",
    "collected_at_utc",
    "toolchain",
    "metrics",
    "artifacts",
)
ALLOWED_NSIGHT_PROFILE_KEYS = frozenset((*REQUIRED_NSIGHT_PROFILE_KEYS, "command", "gpu"))
REQUIRED_NSIGHT_ARTIFACT_KEYS = ("ncu_report", "nsys_report")
ALLOWED_NSIGHT_ARTIFACT_KEYS = frozenset((*REQUIRED_NSIGHT_ARTIFACT_KEYS, "ncu_csv", "nsys_stats"))
TOOLCHAIN_BINARIES = ("nvcc", "ncu", "nsys")
TOOLCHAIN_TOOLS = ("triton", *TOOLCHAIN_BINARIES)
REQUIRED_TOOLCHAIN_KEYS = frozenset(TOOLCHAIN_TOOLS)
NCU_METRIC_ALIASES: dict[str, str] = {
    "sm_occupancy_pct": "sm_occupancy_pct",
    "sm__warps_active.avg.pct_of_peak_sustained_active": "sm_occupancy_pct",
    "dram_throughput_pct": "dram_throughput_pct",
    "gpu__dram_throughput.avg.pct_of_peak_sustained_elapsed": "dram_throughput_pct",
    "dram__throughput.avg.pct_of_peak_sustained_elapsed": "dram_throughput_pct",
    "achieved_tflops": "achieved_tflops",
    "ffma_per_cycle": "ffma_per_cycle",
    "sm__sass_thread_inst_executed_op_ffma_pred_on.sum.per_cycle_elapsed": "ffma_per_cycle",
    "sm_clock_hz": "sm_clock_hz",
    "sm__cycles_elapsed.avg.per_second": "sm_clock_hz",
    "sm_throughput_pct": "sm_throughput_pct",
    "sm__throughput.avg.pct_of_peak_sustained_elapsed": "sm_throughput_pct",
    "warp_stall_long_scoreboard_pct": "warp_stall_long_scoreboard_pct",
    "smsp__warp_issue_stalled_long_scoreboard_per_warp_active.pct": "warp_stall_long_scoreboard_pct",
}
DEFAULT_PROFILE_CMD: tuple[str, ...] = (
    sys.executable,
    "-c",
    "import torch; x = torch.randn((1024, 1024), device='cuda'); _ = x @ x; torch.cuda.synchronize()",
)
NCCL_COLLECTIVE_SCHEMA = "arkhe-nccl-collective/v1"
REQUIRED_NCCL_COLLECTIVES = ("all_reduce", "all_gather")
ALLOWED_NCCL_COLLECTIVES = frozenset(
    (*REQUIRED_NCCL_COLLECTIVES, "reduce_scatter", "all_to_all", "broadcast")
)
DEFAULT_MIN_OVERLAP_RATIO = 0.0
DEFAULT_MAX_STRAGGLER_RATIO = 1.5
MAX_NCCL_TIMEOUT_SEC = 1800.0
REQUIRED_NCCL_COLLECTIVE_KEYS = (
    "schema",
    "authority",
    "capability_demonstrated",
    "agi_established",
    "world_size",
    "collectives",
    "overlap_ratio",
    "anti_deadlock",
)
ALLOWED_NCCL_COLLECTIVE_KEYS = frozenset(
    (
        *REQUIRED_NCCL_COLLECTIVE_KEYS,
        "collected_at_utc",
        "topology",
        "nccl_version",
        "backend",
        "notes",
    )
)
REQUIRED_NCCL_OP_KEYS = (
    "busbw_gb_s",
    "algbw_gb_s",
    "latency_ms",
    "max_rank_ms",
    "median_rank_ms",
)
ALLOWED_NCCL_OP_KEYS = frozenset(
    (
        *REQUIRED_NCCL_OP_KEYS,
        "message_bytes",
        "iterations",
        "straggler_ratio",
        "dtype",
    )
)
REQUIRED_NCCL_ANTI_DEADLOCK_KEYS = (
    "torch_nccl_async_error_handling",
    "nccl_timeout_sec",
)
ALLOWED_NCCL_ANTI_DEADLOCK_KEYS = frozenset(
    (
        *REQUIRED_NCCL_ANTI_DEADLOCK_KEYS,
        "nccl_blocking_wait",
        "shm_size",
    )
)
PCIE_TOPO_TOKENS = frozenset(("PIX", "PXB", "PHB", "NODE", "SYS"))
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")
GPU_TOPO_DEV_RE = re.compile(r"\AGPU\d+\Z")
RDMA_TOPO_DEV_RE = re.compile(r"\A(?:NIC\d+|IB\d+|HCA\d+|mlx\d+_\d+)\Z", re.IGNORECASE)
NVLINK_TOKEN_RE = re.compile(r"\ANV\d+\Z", re.IGNORECASE)
NVSWITCH_TOKENS = frozenset(("NVSWITCH", "NVS"))


def _is_strict_sha256_hex_fallback(value: Any, *, allow_zero: bool = False) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    if not all(ch in _STRICT_HEX_LOWER_CHARS for ch in value):
        return False
    return allow_zero or value != "0" * 64


def is_strict_sha256_hex(value: Any, *, allow_zero: bool = False) -> bool:
    """Valida digest SHA-256 hexadecimal estrito via SSOT de `arkhe_runtime` com fallback stdlib."""
    if _ssot_is_strict_sha256_hex is not None:
        return bool(
            _ssot_is_strict_sha256_hex(
                value,
                allow_zero=allow_zero,
                lowercase_only=True,
                allow_0x_prefix=False,
                allow_sha256_prefix=False,
            )
        )
    return _is_strict_sha256_hex_fallback(value, allow_zero=allow_zero)


class ValidationError(RuntimeError):
    """Erro fail-closed emitido durante validacao de manifesto, hardware ou modelo."""


def parse_strict_json(raw: str) -> Any:
    """Desserializa JSON estritamente via helper compartilhado F0.1 de `verify_federation_contract`."""
    try:
        return loads_strict_json(raw)
    except StrictJsonF01Error as exc:
        if exc.reason == STRICT_JSON_REASON_NON_FINITE:
            raise ValidationError(f"valor JSON nao finito: {exc}") from exc
        raise ValidationError(f"manifesto JSON invalido: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValidationError(f"manifesto JSON invalido: {exc}") from exc


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_strict_json(path: Path, data: dict[str, Any]) -> None:
    payload = json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    path.write_text(payload, encoding="utf-8")


def _require_strict_int(value: Any, *, field_name: str, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        comparator = "inteiro positivo" if minimum == 1 else f"inteiro >= {minimum}"
        raise ValidationError(f"{field_name} deve ser {comparator}")
    return value


def _require_strict_finite_number(
    value: Any,
    *,
    field_name: str,
    minimum: float,
    maximum: float | None = None,
) -> float:
    bounds_msg = (
        f"numero finito no intervalo [{minimum}, {maximum}]"
        if maximum is not None
        else f"numero finito >= {minimum}"
    )
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{field_name} deve ser {bounds_msg}")
    numeric = float(value)
    if (
        not math.isfinite(numeric)
        or numeric < minimum
        or (maximum is not None and numeric > maximum)
    ):
        raise ValidationError(f"{field_name} deve ser {bounds_msg}")
    return numeric


def _require_non_empty_str(value: Any, *, field_name: str, require_printable: bool = False) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field_name} deve ser string nao vazia")
    if require_printable and not value.isprintable():
        raise ValidationError(f"{field_name} deve ser string nao vazia sem caracteres de controle")
    return value


def _resolve_confined_repo_path(
    raw_path: Any,
    *,
    field_name: str,
    repo_root: Path | None = None,
) -> tuple[str, Path]:
    base = repo_root if repo_root is not None else REPO_ROOT
    try:
        return resolve_confined_path(
            raw_path,
            base_dir=base,
            field_name=field_name,
            base_label="diretorio raiz do repositorio",
        )
    except PathConfinementError as exc:
        raise ValidationError(str(exc)) from exc


def _validate_benchmark_paths(
    raw_benchmarks: Any, *, repo_root: Path | None = None
) -> tuple[str, ...]:
    if not isinstance(raw_benchmarks, list) or not raw_benchmarks:
        raise ValidationError("benchmarks deve ser uma lista nao vazia de caminhos relativos")
    validated: list[str] = []
    for idx, item in enumerate(raw_benchmarks):
        rel, _ = _resolve_confined_repo_path(
            item,
            field_name=f"benchmarks[{idx}]",
            repo_root=repo_root,
        )
        validated.append(rel)
    return tuple(validated)


@dataclass(frozen=True, slots=True)
class GpuEvalBudget:
    """Orcamento estrito de execucao do manifesto GPU (`strict=True`, `extra='forbid'`)."""

    strict: ClassVar[bool] = True
    extra: ClassVar[str] = "forbid"

    max_tokens: int
    output_cap: int
    max_wall_clock_seconds: int
    max_tool_calls: int | None = None

    def __post_init__(self) -> None:
        _require_strict_int(self.max_tokens, field_name="budget.max_tokens", minimum=1)
        _require_strict_int(self.output_cap, field_name="budget.output_cap", minimum=1)
        _require_strict_int(
            self.max_wall_clock_seconds,
            field_name="budget.max_wall_clock_seconds",
            minimum=1,
        )
        if self.output_cap > self.max_tokens:
            raise ValidationError("budget.output_cap nao pode exceder budget.max_tokens")
        if self.max_tool_calls is not None:
            _require_strict_int(
                self.max_tool_calls,
                field_name="budget.max_tool_calls",
                minimum=0,
            )

    @classmethod
    def from_dict(cls, data: Any) -> GpuEvalBudget:
        if not isinstance(data, dict):
            raise ValidationError("budget deve ser um objeto JSON")
        unknown = sorted(set(data) - ALLOWED_BUDGET_KEYS)
        if unknown:
            raise ValidationError(f"campos desconhecidos em budget: {unknown}")
        max_tool_calls: int | None = None
        if "max_tool_calls" in data:
            max_tool_calls = _require_strict_int(
                data["max_tool_calls"],
                field_name="budget.max_tool_calls",
                minimum=0,
            )
        return cls(
            max_tokens=_require_strict_int(
                data.get("max_tokens"),
                field_name="budget.max_tokens",
                minimum=1,
            ),
            output_cap=_require_strict_int(
                data.get("output_cap"),
                field_name="budget.output_cap",
                minimum=1,
            ),
            max_wall_clock_seconds=_require_strict_int(
                data.get("max_wall_clock_seconds"),
                field_name="budget.max_wall_clock_seconds",
                minimum=1,
            ),
            max_tool_calls=max_tool_calls,
        )

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "max_tokens": self.max_tokens,
            "output_cap": self.output_cap,
            "max_wall_clock_seconds": self.max_wall_clock_seconds,
        }
        if self.max_tool_calls is not None:
            payload["max_tool_calls"] = self.max_tool_calls
        return payload


@dataclass(frozen=True, slots=True)
class GpuEvalEpistemicLimits:
    """Limites epistemicos fail-closed do manifesto GPU (`strict=True`, `extra='forbid'`)."""

    strict: ClassVar[bool] = True
    extra: ClassVar[str] = "forbid"

    capability_demonstrated: bool
    agi_established: bool
    requires_independent_external_review: bool

    def __post_init__(self) -> None:
        if self.capability_demonstrated is not False:
            raise ValidationError(
                "epistemic_limits.capability_demonstrated deve ser false neste runner"
            )
        if self.agi_established is not False:
            raise ValidationError("epistemic_limits.agi_established deve ser false neste runner")
        if self.requires_independent_external_review is not True:
            raise ValidationError(
                "epistemic_limits.requires_independent_external_review deve ser true neste runner"
            )

    @classmethod
    def from_dict(cls, data: Any) -> GpuEvalEpistemicLimits:
        if not isinstance(data, dict):
            raise ValidationError("epistemic_limits deve ser um objeto JSON")
        unknown = sorted(set(data) - ALLOWED_EPISTEMIC_LIMITS_KEYS)
        if unknown:
            raise ValidationError(f"campos desconhecidos em epistemic_limits: {unknown}")
        missing = [
            key
            for key in (
                "capability_demonstrated",
                "agi_established",
                "requires_independent_external_review",
            )
            if key not in data
        ]
        if missing:
            raise ValidationError(f"campos obrigatorios ausentes em epistemic_limits: {missing}")
        return cls(
            capability_demonstrated=data["capability_demonstrated"],
            agi_established=data["agi_established"],
            requires_independent_external_review=data["requires_independent_external_review"],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "capability_demonstrated": self.capability_demonstrated,
            "agi_established": self.agi_established,
            "requires_independent_external_review": self.requires_independent_external_review,
        }


@dataclass(frozen=True, slots=True)
class GpuEvalManifest:
    """Validador declarativo tipado para `arkhe-gpu-eval-manifest/v1` (`strict=True`, `extra='forbid'`)."""

    strict: ClassVar[bool] = True
    extra: ClassVar[str] = "forbid"

    schema: str
    authority: bool
    run_profile: str
    expected_weights_sha256: str
    min_gpu_vram_mb: int
    budget: GpuEvalBudget
    seed: int
    temperature: float
    benchmarks: tuple[str, ...]
    epistemic_limits: GpuEvalEpistemicLimits
    model_pin_ref: str | None = None

    def __post_init__(self) -> None:
        if self.schema != "arkhe-gpu-eval-manifest/v1":
            raise ValidationError(f"schema nao suportado: {self.schema!r}")
        if self.authority is not False:
            raise ValidationError("manifesto deve declarar authority=false")
        _require_non_empty_str(self.run_profile, field_name="run_profile", require_printable=True)
        if not is_strict_sha256_hex(self.expected_weights_sha256, allow_zero=False):
            raise ValidationError("expected_weights_sha256 invalido ou nulo")
        _require_strict_int(self.min_gpu_vram_mb, field_name="min_gpu_vram_mb", minimum=1)
        if not isinstance(self.budget, GpuEvalBudget):
            raise ValidationError("budget deve ser instancia valida de GpuEvalBudget")
        _require_strict_int(self.seed, field_name="seed", minimum=0)
        _require_strict_finite_number(
            self.temperature, field_name="temperature", minimum=0.0, maximum=2.0
        )
        if not isinstance(self.benchmarks, tuple) or not self.benchmarks:
            raise ValidationError("benchmarks deve ser uma lista nao vazia de caminhos relativos")
        for idx, rel in enumerate(self.benchmarks):
            _resolve_confined_repo_path(rel, field_name=f"benchmarks[{idx}]")
        if not isinstance(self.epistemic_limits, GpuEvalEpistemicLimits):
            raise ValidationError(
                "epistemic_limits deve ser instancia valida de GpuEvalEpistemicLimits"
            )
        if self.model_pin_ref is not None:
            _resolve_confined_repo_path(self.model_pin_ref, field_name="model_pin_ref")

    @classmethod
    def from_dict(cls, data: Any) -> GpuEvalManifest:
        if not isinstance(data, dict):
            raise ValidationError("manifesto deve ser um objeto JSON")
        unknown = sorted(set(data) - ALLOWED_MANIFEST_KEYS)
        if unknown:
            raise ValidationError(f"campos desconhecidos no manifesto: {unknown}")
        missing = [k for k in REQUIRED_MANIFEST_KEYS if k not in data]
        if missing:
            raise ValidationError(f"campos obrigatorios ausentes no manifesto: {missing}")
        model_pin_ref: str | None = None
        if "model_pin_ref" in data:
            model_pin_ref, _ = _resolve_confined_repo_path(
                data["model_pin_ref"],
                field_name="model_pin_ref",
            )
        return cls(
            schema=data["schema"],
            authority=data["authority"],
            run_profile=_require_non_empty_str(
                data["run_profile"], field_name="run_profile", require_printable=True
            ),
            expected_weights_sha256=data["expected_weights_sha256"],
            min_gpu_vram_mb=_require_strict_int(
                data["min_gpu_vram_mb"],
                field_name="min_gpu_vram_mb",
                minimum=1,
            ),
            budget=GpuEvalBudget.from_dict(data["budget"]),
            seed=_require_strict_int(data["seed"], field_name="seed", minimum=0),
            temperature=_require_strict_finite_number(
                data["temperature"],
                field_name="temperature",
                minimum=0.0,
                maximum=2.0,
            ),
            benchmarks=_validate_benchmark_paths(data["benchmarks"]),
            epistemic_limits=GpuEvalEpistemicLimits.from_dict(data["epistemic_limits"]),
            model_pin_ref=model_pin_ref,
        )

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema": self.schema,
            "authority": self.authority,
            "run_profile": self.run_profile,
        }
        if self.model_pin_ref is not None:
            payload["model_pin_ref"] = self.model_pin_ref
        payload.update(
            {
                "expected_weights_sha256": self.expected_weights_sha256,
                "min_gpu_vram_mb": self.min_gpu_vram_mb,
                "budget": self.budget.to_dict(),
                "seed": self.seed,
                "temperature": self.temperature,
                "benchmarks": list(self.benchmarks),
                "epistemic_limits": self.epistemic_limits.to_dict(),
            }
        )
        return payload


def load_strict_manifest(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ValidationError(f"manifesto nao encontrado: {path}")
    raw = path.read_text(encoding="utf-8")
    data = parse_strict_json(raw)
    return GpuEvalManifest.from_dict(data).to_dict()


def probe_gpu() -> dict[str, Any]:
    smi = shutil.which("nvidia-smi")
    if not smi:
        return {"available": False, "gpus": [], "reason": "nvidia-smi nao encontrado"}
    try:
        proc = subprocess.run(
            [
                smi,
                "--query-gpu=name,driver_version,memory.total,compute_cap",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": False, "gpus": [], "reason": str(exc)}
    if proc.returncode != 0:
        return {
            "available": False,
            "gpus": [],
            "reason": proc.stderr.strip() or f"exit={proc.returncode}",
        }
    gpus: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) != 4:
            continue
        try:
            mem_mb = int(float(parts[2]))
        except ValueError:
            mem_mb = 0
        gpus.append(
            {
                "name": parts[0],
                "driver_version": parts[1],
                "memory_total_mb": mem_mb,
                "compute_cap": parts[3],
            }
        )
    return {
        "available": bool(gpus),
        "gpus": gpus,
        "reason": "ok" if gpus else "nenhuma GPU listada",
    }


def _empty_gpu_topology(reason: str) -> dict[str, Any]:
    return {
        "available": False,
        "gpu_count": 0,
        "interconnect_class": "NONE",
        "interconnects": {
            "nvlink": False,
            "nvswitch": False,
            "pcie": False,
            "rdma_ib": False,
        },
        "nvlink_links": 0,
        "pcie_links": 0,
        "rdma_devices": [],
        "gpu_pair_links": {},
        "matrix": {},
        "reason": reason,
    }


def _is_topo_device(token: str) -> bool:
    return bool(GPU_TOPO_DEV_RE.fullmatch(token) or RDMA_TOPO_DEV_RE.fullmatch(token))


def parse_nvidia_smi_topo(stdout: str) -> dict[str, Any]:
    """Faz parsing deterministico de `nvidia-smi topo -m` classificando NVLink/NVSwitch, PCIe e RDMA/IB."""
    cleaned = ANSI_ESCAPE_RE.sub("", stdout)
    device_columns: list[str] = []
    matrix: dict[str, dict[str, str]] = {}

    for raw_line in cleaned.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        lowered = stripped.lower()
        if lowered.startswith("legend:") or lowered.startswith("nic legend:"):
            break
        tokens = stripped.split()
        if not tokens:
            continue
        if not device_columns:
            cols: list[str] = []
            for tok in tokens:
                if _is_topo_device(tok):
                    cols.append(tok)
                elif cols:
                    break
            if cols:
                device_columns = cols
            continue

        row_dev = tokens[0]
        if not _is_topo_device(row_dev):
            continue
        cell_tokens = tokens[1 : 1 + len(device_columns)]
        if len(cell_tokens) < len(device_columns):
            continue
        matrix[row_dev] = {
            col_dev: cell.strip() for col_dev, cell in zip(device_columns, cell_tokens, strict=True)
        }

    gpu_devs = [dev for dev in device_columns if GPU_TOPO_DEV_RE.fullmatch(dev) and dev in matrix]
    if not gpu_devs:
        return _empty_gpu_topology("nenhuma GPU listada na matriz nvidia-smi topo -m")

    rdma_devices = sorted(dev for dev in device_columns if RDMA_TOPO_DEV_RE.fullmatch(dev))
    nvlink_detected = False
    nvswitch_detected = False
    pcie_detected = False
    nvlink_links = 0
    pcie_links = 0
    gpu_pair_links: dict[str, str] = {}

    for idx_a, dev_a in enumerate(gpu_devs):
        for dev_b in gpu_devs[idx_a + 1 :]:
            link = matrix[dev_a].get(dev_b, "").strip()
            if not link or link.upper() == "X":
                continue
            gpu_pair_links[f"{dev_a}-{dev_b}"] = link
            upper_link = link.upper()
            if upper_link in NVSWITCH_TOKENS:
                nvswitch_detected = True
                nvlink_detected = True
                nvlink_links += 1
            elif NVLINK_TOKEN_RE.fullmatch(upper_link):
                nvlink_detected = True
                nvlink_links += 1
            elif upper_link in PCIE_TOPO_TOKENS:
                pcie_detected = True
                pcie_links += 1

    rdma_ib_detected = bool(rdma_devices)
    if nvswitch_detected:
        interconnect_class = "NVSwitch"
    elif nvlink_detected:
        interconnect_class = "NVLink"
    elif pcie_detected:
        interconnect_class = "PCIe"
    elif rdma_ib_detected:
        interconnect_class = "RDMA/IB"
    elif len(gpu_devs) == 1:
        interconnect_class = "SINGLE_GPU"
    else:
        interconnect_class = "NONE"

    return {
        "available": True,
        "gpu_count": len(gpu_devs),
        "interconnect_class": interconnect_class,
        "interconnects": {
            "nvlink": nvlink_detected,
            "nvswitch": nvswitch_detected,
            "pcie": pcie_detected,
            "rdma_ib": rdma_ib_detected,
        },
        "nvlink_links": nvlink_links,
        "pcie_links": pcie_links,
        "rdma_devices": rdma_devices,
        "gpu_pair_links": gpu_pair_links,
        "matrix": matrix,
        "reason": "ok",
    }


def probe_gpu_topology() -> dict[str, Any]:
    """Executa `nvidia-smi topo -m` com degradacao honesta quando sem GPU."""
    smi = shutil.which("nvidia-smi")
    if not smi:
        return _empty_gpu_topology("nvidia-smi nao encontrado")
    try:
        proc = subprocess.run(
            [smi, "topo", "-m"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return _empty_gpu_topology(str(exc))
    if proc.returncode != 0:
        reason = proc.stderr.strip() or proc.stdout.strip() or f"exit={proc.returncode}"
        return _empty_gpu_topology(reason)
    return parse_nvidia_smi_topo(proc.stdout)


def _is_finite_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def default_nccl_collective_report() -> dict[str, Any]:
    return {
        "provided": False,
        "validated": False,
        "schema": None,
        "world_size": None,
        "sha256": None,
    }


def validate_nccl_collective_report(
    report: dict[str, Any],
    *,
    min_overlap_ratio: float = DEFAULT_MIN_OVERLAP_RATIO,
    max_straggler_ratio: float = DEFAULT_MAX_STRAGGLER_RATIO,
) -> dict[str, Any]:
    """Valida de forma fail-closed um relatorio no contrato arkhe-nccl-collective/v1."""
    if not _is_finite_number(min_overlap_ratio) or not (0.0 <= float(min_overlap_ratio) <= 1.0):
        raise ValidationError("min_overlap_ratio deve ser numero finito no intervalo [0.0, 1.0]")
    if not _is_finite_number(max_straggler_ratio) or float(max_straggler_ratio) < 1.0:
        raise ValidationError("max_straggler_ratio deve ser numero finito >= 1.0")
    if not isinstance(report, dict):
        raise ValidationError("relatorio NCCL deve ser um objeto JSON")
    unknown = sorted(set(report) - ALLOWED_NCCL_COLLECTIVE_KEYS)
    if unknown:
        raise ValidationError(f"campos desconhecidos em {NCCL_COLLECTIVE_SCHEMA}: {unknown}")
    missing = [k for k in REQUIRED_NCCL_COLLECTIVE_KEYS if k not in report]
    if missing:
        raise ValidationError(
            f"campos obrigatorios ausentes em {NCCL_COLLECTIVE_SCHEMA}: {missing}"
        )
    if report["schema"] != NCCL_COLLECTIVE_SCHEMA:
        raise ValidationError(
            f"schema NCCL nao suportado: {report['schema']!r} (esperado: {NCCL_COLLECTIVE_SCHEMA!r})"
        )
    for flag in ("authority", "capability_demonstrated", "agi_established"):
        if report[flag] is not False:
            raise ValidationError(f"{NCCL_COLLECTIVE_SCHEMA}.{flag} deve ser false")

    world_size = report["world_size"]
    if not isinstance(world_size, int) or isinstance(world_size, bool) or world_size < 2:
        raise ValidationError("world_size deve ser inteiro >= 2")

    collectives = report["collectives"]
    if not isinstance(collectives, dict):
        raise ValidationError("collectives deve ser um objeto JSON")
    unknown_ops = sorted(set(collectives) - ALLOWED_NCCL_COLLECTIVES)
    if unknown_ops:
        raise ValidationError(f"coletivas NCCL desconhecidas: {unknown_ops}")
    missing_ops = [op for op in REQUIRED_NCCL_COLLECTIVES if op not in collectives]
    if missing_ops:
        raise ValidationError(f"coletivas NCCL obrigatorias ausentes: {missing_ops}")

    for op_name, op_data in collectives.items():
        if not isinstance(op_data, dict):
            raise ValidationError(f"collectives.{op_name} deve ser um objeto JSON")
        unknown_op_keys = sorted(set(op_data) - ALLOWED_NCCL_OP_KEYS)
        if unknown_op_keys:
            raise ValidationError(
                f"campos desconhecidos em collectives.{op_name}: {unknown_op_keys}"
            )
        missing_op_keys = [k for k in REQUIRED_NCCL_OP_KEYS if k not in op_data]
        if missing_op_keys:
            raise ValidationError(
                f"campos obrigatorios ausentes em collectives.{op_name}: {missing_op_keys}"
            )
        for metric_key in (
            "busbw_gb_s",
            "algbw_gb_s",
            "latency_ms",
            "max_rank_ms",
            "median_rank_ms",
        ):
            _require_finite_float(op_data, metric_key, strictly_positive=True)
        max_rank_ms = float(op_data["max_rank_ms"])
        median_rank_ms = float(op_data["median_rank_ms"])
        if max_rank_ms < median_rank_ms:
            raise ValidationError(
                f"collectives.{op_name}: max_rank_ms ({max_rank_ms}) < median_rank_ms ({median_rank_ms})"
            )
        computed_straggler = max_rank_ms / median_rank_ms
        if "straggler_ratio" in op_data:
            provided_straggler = _require_finite_float(
                op_data, "straggler_ratio", strictly_positive=True
            )
            if abs(provided_straggler - computed_straggler) > 1e-3:
                raise ValidationError(
                    f"collectives.{op_name}.straggler_ratio inconsistente: "
                    f"declarado={provided_straggler}, calculado={computed_straggler:.4f}"
                )
        if computed_straggler > float(max_straggler_ratio):
            raise ValidationError(
                f"collectives.{op_name}.straggler_ratio acima do limiar fail-closed: "
                f"{computed_straggler:.4f} > {float(max_straggler_ratio):.4f}"
            )
        if "message_bytes" in op_data:
            _require_pos_int(op_data, "message_bytes")
        if "iterations" in op_data:
            _require_pos_int(op_data, "iterations")
        if "dtype" in op_data:
            dtype_val = op_data["dtype"]
            if not isinstance(dtype_val, str) or not dtype_val.strip():
                raise ValidationError(f"collectives.{op_name}.dtype deve ser string nao vazia")

    overlap_raw = report["overlap_ratio"]
    if not _is_finite_number(overlap_raw):
        raise ValidationError("overlap_ratio deve ser numero finito")
    overlap_ratio = float(overlap_raw)
    if not (0.0 <= overlap_ratio <= 1.0):
        raise ValidationError(f"overlap_ratio fora do intervalo [0.0, 1.0]: {overlap_ratio}")
    if overlap_ratio < float(min_overlap_ratio):
        raise ValidationError(
            f"overlap_ratio abaixo do piso minimo: {overlap_ratio:.4f} < {float(min_overlap_ratio):.4f}"
        )

    anti_deadlock = report["anti_deadlock"]
    if not isinstance(anti_deadlock, dict):
        raise ValidationError("anti_deadlock deve ser um objeto JSON")
    unknown_ad = sorted(set(anti_deadlock) - ALLOWED_NCCL_ANTI_DEADLOCK_KEYS)
    if unknown_ad:
        raise ValidationError(f"campos desconhecidos em anti_deadlock: {unknown_ad}")
    missing_ad = [k for k in REQUIRED_NCCL_ANTI_DEADLOCK_KEYS if k not in anti_deadlock]
    if missing_ad:
        raise ValidationError(f"campos obrigatorios ausentes em anti_deadlock: {missing_ad}")
    if anti_deadlock["torch_nccl_async_error_handling"] is not True:
        raise ValidationError(
            "anti_deadlock.torch_nccl_async_error_handling deve ser true (guarda anti-deadlock)"
        )
    timeout_sec = _require_finite_float(anti_deadlock, "nccl_timeout_sec", strictly_positive=True)
    if timeout_sec > MAX_NCCL_TIMEOUT_SEC:
        raise ValidationError(
            f"anti_deadlock.nccl_timeout_sec excede o teto fail-closed ({MAX_NCCL_TIMEOUT_SEC}s): {timeout_sec}"
        )
    if "nccl_blocking_wait" in anti_deadlock and not isinstance(
        anti_deadlock["nccl_blocking_wait"], bool
    ):
        raise ValidationError("anti_deadlock.nccl_blocking_wait deve ser booleano")
    if "shm_size" in anti_deadlock:
        shm_val = anti_deadlock["shm_size"]
        if not isinstance(shm_val, str) or not shm_val.strip():
            raise ValidationError("anti_deadlock.shm_size deve ser string nao vazia")

    for text_field in ("collected_at_utc", "nccl_version", "backend"):
        if text_field in report:
            val = report[text_field]
            if not isinstance(val, str) or not val.strip():
                raise ValidationError(f"{text_field} deve ser string nao vazia")
    if "notes" in report and not isinstance(report["notes"], str):
        raise ValidationError("notes deve ser string")
    if "topology" in report and not isinstance(report["topology"], dict):
        raise ValidationError("topology deve ser um objeto JSON")

    return report


def load_strict_nccl_collective(
    path: Path,
    *,
    min_overlap_ratio: float = DEFAULT_MIN_OVERLAP_RATIO,
    max_straggler_ratio: float = DEFAULT_MAX_STRAGGLER_RATIO,
) -> dict[str, Any]:
    """Carrega e valida de forma fail-closed um JSON no contrato arkhe-nccl-collective/v1."""
    if not path.is_file():
        raise ValidationError(f"relatorio NCCL nao encontrado: {path}")
    raw = path.read_text(encoding="utf-8")
    data = parse_strict_json(raw)
    return validate_nccl_collective_report(
        data,
        min_overlap_ratio=min_overlap_ratio,
        max_straggler_ratio=max_straggler_ratio,
    )


def detect_python_packages() -> dict[str, bool]:
    pkgs = ("torch", "jax", "llama_cpp", "transformers", "vllm", "triton")
    return {name: importlib.util.find_spec(name) is not None for name in pkgs}


def _require_pos_int(data: dict[str, Any], key: str) -> int:
    val = data.get(key)
    if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
        raise ValidationError(f"campo {key!r} deve ser inteiro positivo")
    return val


def _require_non_neg_int(data: dict[str, Any], key: str) -> int:
    val = data.get(key)
    if not isinstance(val, int) or isinstance(val, bool) or val < 0:
        raise ValidationError(f"campo {key!r} deve ser inteiro nao negativo")
    return val


def _require_finite_float(
    data: dict[str, Any], key: str, *, strictly_positive: bool = False
) -> float:
    val = data.get(key)
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValidationError(f"campo {key!r} deve ser numero finito")
    fval = float(val)
    if not math.isfinite(fval):
        raise ValidationError(f"campo {key!r} nao e finito")
    if strictly_positive and fval <= 0.0:
        raise ValidationError(f"campo {key!r} deve ser estritamente positivo")
    if not strictly_positive and fval < 0.0:
        raise ValidationError(f"campo {key!r} deve ser nao negativo")
    return fval


def validate_kernel_parity_record(
    record: dict[str, Any],
    *,
    require_verified: bool = True,
) -> dict[str, Any]:
    """Valida contrato JSON arkhe-gpu-kernel-parity/v1 de forma fail-closed."""
    if not isinstance(record, dict):
        raise ValidationError("registro de paridade de kernel deve ser um objeto JSON")
    unknown = sorted(set(record) - ALLOWED_KERNEL_PARITY_RECORD_KEYS)
    if unknown:
        raise ValidationError(f"campos desconhecidos em {KERNEL_PARITY_SCHEMA}: {unknown}")
    missing = [k for k in REQUIRED_KERNEL_PARITY_RECORD_KEYS if k not in record]
    if missing:
        raise ValidationError(f"campos obrigatorios ausentes em {KERNEL_PARITY_SCHEMA}: {missing}")
    if record["schema"] != KERNEL_PARITY_SCHEMA:
        raise ValidationError(f"schema de paridade nao suportado: {record['schema']!r}")
    for flag in ("authority", "capability_demonstrated", "agi_established"):
        if record[flag] is not False:
            raise ValidationError(f"{KERNEL_PARITY_SCHEMA}.{flag} deve ser false")
    backend = record["backend"]
    if not isinstance(backend, str) or backend not in ALLOWED_KERNEL_BACKENDS:
        raise ValidationError(
            f"backend de kernel invalido: {backend!r} (permitidos: {ALLOWED_KERNEL_BACKENDS})"
        )

    for key in ("M", "N", "K", "tile_m", "tile_n", "tile_k"):
        _require_pos_int(record, key)
    shared_mem_bytes = _require_non_neg_int(record, "shared_mem_bytes")
    if backend == "cuda" and shared_mem_bytes <= 0:
        raise ValidationError("backend cuda exige shared_mem_bytes > 0")

    atol = _require_finite_float(record, "atol", strictly_positive=True)
    _require_finite_float(record, "rtol", strictly_positive=False)
    max_abs_err = _require_finite_float(record, "max_abs_err", strictly_positive=False)
    _require_finite_float(record, "tflops", strictly_positive=False)
    _require_finite_float(record, "gb_s", strictly_positive=False)

    if "latency_ms" in record:
        _require_finite_float(record, "latency_ms", strictly_positive=False)
    if "reference_backend" in record:
        ref = record["reference_backend"]
        if not isinstance(ref, str) or ref not in ALLOWED_REFERENCE_BACKENDS:
            raise ValidationError(f"reference_backend invalido: {ref!r}")
    if "kernel_sha256" in record:
        ksha = record["kernel_sha256"]
        if not is_strict_sha256_hex(ksha, allow_zero=False):
            raise ValidationError("kernel_sha256 deve ser SHA-256 hexadecimal valido e nao nulo")
    if "autotune_config" in record and not isinstance(record["autotune_config"], dict):
        raise ValidationError("autotune_config deve ser um objeto JSON")
    if "cuda_comparison" in record and not isinstance(record["cuda_comparison"], dict):
        raise ValidationError("cuda_comparison deve ser um objeto JSON")

    verified = record["verified"]
    if not isinstance(verified, bool):
        raise ValidationError("campo 'verified' deve ser booleano")
    if verified and max_abs_err > atol:
        raise ValidationError(
            f"registro inconsistente: verified=true com max_abs_err={max_abs_err} > atol={atol}"
        )
    if require_verified:
        if not verified:
            raise ValidationError(f"resultado de paridade nao verificado para backend={backend!r}")
        if max_abs_err > atol:
            raise ValidationError(
                f"divergencia numerica acima de atol para backend={backend!r}: "
                f"max_abs_err={max_abs_err} > atol={atol}"
            )
    return record


def load_strict_kernel_parity(path: Path, *, require_verified: bool = True) -> dict[str, Any]:
    if not path.is_file():
        raise ValidationError(f"registro de paridade nao encontrado: {path}")
    raw = path.read_text(encoding="utf-8")
    data = parse_strict_json(raw)
    return validate_kernel_parity_record(data, require_verified=require_verified)


def generate_deterministic_matrices(
    m: int, n: int, k: int, seed: int = 42
) -> tuple[list[float], list[float]]:
    """Gera matrizes A (M x K) e B (K x N) com fracoes diadicas exatas em IEEE 754 float32."""
    if m <= 0 or n <= 0 or k <= 0:
        raise ValidationError("dimensoes M, N e K devem ser inteiros positivos")
    a = [(((i * 131 + p * 17 + seed) % 97) - 48) / 32.0 for i in range(m) for p in range(k)]
    b = [(((p * 53 + j * 29 + seed) % 89) - 44) / 32.0 for p in range(k) for j in range(n)]
    return a, b


def cpu_reference_matmul(
    m: int, n: int, k: int, seed: int = 42
) -> tuple[list[float], list[float], list[float]]:
    """Calcula C = A @ B em CPU (stdlib pura) para referencia deterministica."""
    a, b = generate_deterministic_matrices(m, n, k, seed=seed)
    c = [0.0] * (m * n)
    for i in range(m):
        row_a = i * k
        row_c = i * n
        for p in range(k):
            a_ip = a[row_a + p]
            row_b = p * n
            for j in range(n):
                c[row_c + j] += a_ip * b[row_b + j]
    return a, b, c


def run_cpu_ref_matmul_parity(
    m: int,
    n: int,
    k: int,
    *,
    seed: int = 42,
    atol: float = 1e-3,
    rtol: float = 1e-3,
) -> dict[str, Any]:
    """Executa multiplicacao matricial de referencia em CPU e emite registro arkhe-gpu-kernel-parity/v1."""
    t0 = time.perf_counter()
    _, _, c_ref = cpu_reference_matmul(m, n, k, seed=seed)
    elapsed_s = max(time.perf_counter() - t0, 1e-9)
    # Verifica consistencia interna contra uma segunda passada em bloco pequeno (tile=16)
    a, b = generate_deterministic_matrices(m, n, k, seed=seed)
    tile = 16
    c_tiled = [0.0] * (m * n)
    for i0 in range(0, m, tile):
        i_max = min(i0 + tile, m)
        for j0 in range(0, n, tile):
            j_max = min(j0 + tile, n)
            for p0 in range(0, k, tile):
                p_max = min(p0 + tile, k)
                for i in range(i0, i_max):
                    row_a = i * k
                    row_c = i * n
                    for p in range(p0, p_max):
                        a_ip = a[row_a + p]
                        row_b = p * n
                        for j in range(j0, j_max):
                            c_tiled[row_c + j] += a_ip * b[row_b + j]

    max_abs_err = max((abs(x - y) for x, y in zip(c_ref, c_tiled, strict=True)), default=0.0)
    flops = 2.0 * m * n * k
    bytes_moved = 4.0 * (m * k + k * n + m * n)
    record: dict[str, Any] = {
        "schema": KERNEL_PARITY_SCHEMA,
        "authority": False,
        "capability_demonstrated": False,
        "agi_established": False,
        "backend": "cpu-ref",
        "reference_backend": "cpu-ref",
        "M": m,
        "N": n,
        "K": k,
        "tile_m": tile,
        "tile_n": tile,
        "tile_k": tile,
        "shared_mem_bytes": 0,
        "atol": atol,
        "rtol": rtol,
        "max_abs_err": float(max_abs_err),
        "tflops": round(flops / (elapsed_s * 1e12), 8),
        "gb_s": round(bytes_moved / (elapsed_s * 1e9), 6),
        "latency_ms": round(elapsed_s * 1000.0, 4),
        "verified": max_abs_err <= atol,
    }
    return validate_kernel_parity_record(record, require_verified=True)


def run_cuda_tiled_matmul_parity(
    m: int,
    n: int,
    k: int,
    *,
    output_dir: Path,
    seed: int = 42,
    atol: float = 1e-3,
    rtol: float = 1e-3,
) -> dict[str, Any]:
    """Compila e executa o kernel CUDA tiled_matmul.cu via nvcc com checagem fail-closed."""
    if not CUDA_KERNEL_PATH.is_file():
        raise ValidationError(f"kernel CUDA nao encontrado: {CUDA_KERNEL_PATH}")
    nvcc = shutil.which("nvcc")
    if not nvcc:
        raise ValidationError("compilador nvcc nao encontrado no PATH")

    output_dir.mkdir(parents=True, exist_ok=True)
    bin_path = output_dir / "tiled_matmul_cuda"
    compile_proc = subprocess.run(
        [nvcc, "-O3", "-std=c++17", str(CUDA_KERNEL_PATH), "-o", str(bin_path)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if compile_proc.returncode != 0:
        raise ValidationError(
            f"falha na compilacao nvcc de tiled_matmul.cu: "
            f"{compile_proc.stderr.strip() or f'exit={compile_proc.returncode}'}"
        )

    run_proc = subprocess.run(
        [
            str(bin_path),
            "--m",
            str(m),
            "--n",
            str(n),
            "--k",
            str(k),
            "--seed",
            str(seed),
            "--atol",
            str(atol),
            "--rtol",
            str(rtol),
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if run_proc.returncode != 0:
        raise ValidationError(
            f"falha na execucao do kernel CUDA tiled_matmul: "
            f"{run_proc.stderr.strip() or f'exit={run_proc.returncode}'}"
        )

    record = parse_strict_json(run_proc.stdout)
    if not isinstance(record, dict):
        raise ValidationError("saida do kernel CUDA deve ser um objeto JSON")
    if record.get("backend") != "cuda":
        raise ValidationError(f"backend inesperado na saida CUDA: {record.get('backend')!r}")
    if (record.get("M"), record.get("N"), record.get("K")) != (m, n, k):
        raise ValidationError("dimensoes retornadas pelo kernel CUDA divergem da solicitacao")
    record["kernel_sha256"] = sha256_file(CUDA_KERNEL_PATH)
    return validate_kernel_parity_record(record, require_verified=True)


def run_kernel_parity_suite(
    output_dir: Path,
    *,
    m: int = 129,
    n: int = 131,
    k: int = 67,
    seed: int = 42,
    atol: float = 1e-3,
    rtol: float = 1e-3,
    require_gpu_backends: bool = False,
    env: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Executa a suite de paridade de kernels (CPU ref + CUDA + Triton quando disponiveis)."""
    output_dir.mkdir(parents=True, exist_ok=True)
    current_env = env if env is not None else collect_environment(output_dir)
    gpu_available = bool(current_env.get("gpu", {}).get("available", False))
    records: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []

    cpu_record = run_cpu_ref_matmul_parity(m, n, k, seed=seed, atol=atol, rtol=rtol)
    records.append(cpu_record)

    cuda_record: dict[str, Any] | None = None
    if gpu_available and CUDA_KERNEL_PATH.is_file() and shutil.which("nvcc"):
        cuda_record = run_cuda_tiled_matmul_parity(
            m, n, k, output_dir=output_dir, seed=seed, atol=atol, rtol=rtol
        )
        records.append(cuda_record)
    elif require_gpu_backends:
        raise ValidationError(
            "backend CUDA indisponivel (exige GPU NVIDIA, nvcc e ops/gpu/kernels/tiled_matmul.cu)"
        )
    else:
        reason = (
            "GPU NVIDIA indisponivel"
            if not gpu_available
            else "nvcc ou tiled_matmul.cu indisponivel"
        )
        skipped.append({"backend": "cuda", "reason": reason})

    optional_rt = current_env.get("optional_runtimes", {})
    triton_ready = (
        gpu_available
        and TRITON_MATMUL_PATH.is_file()
        and optional_rt.get("torch")
        and optional_rt.get("triton")
    )
    if triton_ready:
        triton_record = run_triton_matmul_parity(
            m, n, k, seed=seed, atol=atol, rtol=rtol, cuda_result=cuda_record
        )
        records.append(triton_record)
    elif require_gpu_backends:
        raise ValidationError(
            "backend Triton indisponivel (exige GPU NVIDIA, torch, triton e triton_matmul.py)"
        )
    else:
        reason = (
            "GPU NVIDIA indisponivel"
            if not gpu_available
            else "torch/triton ou triton_matmul.py indisponivel"
        )
        skipped.append({"backend": "triton", "reason": reason})

    backends_verified = [r["backend"] for r in records]
    gpu_kernels_verified = "cuda" in backends_verified and "triton" in backends_verified
    return {
        "schema": "arkhe-gpu-kernel-parity-suite/v1",
        "record_schema": KERNEL_PARITY_SCHEMA,
        "dimensions": {"M": m, "N": n, "K": k},
        "seed": seed,
        "atol": atol,
        "rtol": rtol,
        "gpu_kernels_verified": gpu_kernels_verified,
        "records": records,
        "skipped_backends": skipped,
    }


def default_toolchain_report() -> dict[str, dict[str, Any]]:
    return {
        tool: {
            "available": False,
            "path": None,
            "version": None,
            "reason": "sonda nao executada",
        }
        for tool in TOOLCHAIN_TOOLS
    }


def parse_tool_version(tool: str, stdout: str, stderr: str = "") -> str | None:
    """Extrai a versao da saida CLI de nvcc, ncu ou nsys."""
    combined = "\n".join(part for part in (stdout, stderr) if part).strip()
    if not combined:
        return None
    if tool == "nvcc":
        match = re.search(r"\bV([0-9]+(?:\.[0-9]+)+)\b", combined)
        if match:
            return match.group(1)
        match = re.search(r"release\s+([0-9]+(?:\.[0-9]+)*)", combined, re.IGNORECASE)
        if match:
            return match.group(1)
    elif tool == "ncu":
        match = re.search(r"Version\s+([0-9][^\s)]*)", combined, re.IGNORECASE)
        if match:
            return match.group(1)
    elif tool == "nsys":
        match = re.search(r"version\s+([0-9][^\s)]*)", combined, re.IGNORECASE)
        if match:
            return match.group(1)
    for line in combined.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped
    return None


def _probe_python_tool(package_name: str) -> dict[str, Any]:
    spec = importlib.util.find_spec(package_name)
    if spec is None:
        return {
            "available": False,
            "path": None,
            "version": None,
            "reason": f"modulo {package_name} nao encontrado",
        }
    try:
        version = importlib.metadata.version(package_name)
    except importlib.metadata.PackageNotFoundError:
        version = None
    return {
        "available": True,
        "path": getattr(spec, "origin", None),
        "version": version,
        "reason": "ok",
    }


def _probe_cli_tool(tool: str) -> dict[str, Any]:
    binary = shutil.which(tool)
    if not binary:
        return {
            "available": False,
            "path": None,
            "version": None,
            "reason": f"{tool} nao encontrado no PATH",
        }
    try:
        proc = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "available": False,
            "path": binary,
            "version": None,
            "reason": str(exc),
        }
    if proc.returncode != 0:
        reason = (proc.stderr or proc.stdout).strip() or f"exit={proc.returncode}"
        return {
            "available": False,
            "path": binary,
            "version": None,
            "reason": reason,
        }
    return {
        "available": True,
        "path": binary,
        "version": parse_tool_version(tool, proc.stdout, proc.stderr),
        "reason": "ok",
    }


def probe_toolchain() -> dict[str, dict[str, Any]]:
    """Sonda o toolchain CUDA/Triton/Nsight no host (triton, nvcc, ncu e nsys)."""
    return {
        "triton": _probe_python_tool("triton"),
        "nvcc": _probe_cli_tool("nvcc"),
        "ncu": _probe_cli_tool("ncu"),
        "nsys": _probe_cli_tool("nsys"),
    }


def _validate_relative_artifact(name: str, value: Any, expected_suffix: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"artifacts.{name} deve ser string nao vazia")
    rel_path = Path(value)
    if rel_path.is_absolute() or ".." in rel_path.parts:
        raise ValidationError(f"artifacts.{name} deve ser caminho relativo seguro: {value!r}")
    if not value.endswith(expected_suffix):
        raise ValidationError(f"artifacts.{name} deve terminar com {expected_suffix!r}: {value!r}")
    return value


def validate_nsight_profile(data: dict[str, Any]) -> dict[str, Any]:
    """Valida estritamente (fail-closed) um payload do schema arkhe-nsight-profile/v1."""
    if not isinstance(data, dict):
        raise ValidationError("perfil Nsight deve ser um objeto JSON")
    unknown = sorted(set(data) - ALLOWED_NSIGHT_PROFILE_KEYS)
    if unknown:
        raise ValidationError(f"campos desconhecidos no perfil Nsight: {unknown}")
    missing = [k for k in REQUIRED_NSIGHT_PROFILE_KEYS if k not in data]
    if missing:
        raise ValidationError(f"campos obrigatorios ausentes no perfil Nsight: {missing}")
    if data["schema"] != NSIGHT_PROFILE_SCHEMA:
        raise ValidationError(
            f"schema Nsight nao suportado: {data['schema']!r} (esperado: {NSIGHT_PROFILE_SCHEMA!r})"
        )
    for flag in ("authority", "capability_demonstrated", "agi_established"):
        if data[flag] is not False:
            raise ValidationError(f"perfil Nsight deve declarar {flag}=false")
    if not isinstance(data["collected_at_utc"], str) or not data["collected_at_utc"].strip():
        raise ValidationError("collected_at_utc deve ser string nao vazia")

    toolchain = data["toolchain"]
    if not isinstance(toolchain, dict):
        raise ValidationError("toolchain deve ser um objeto JSON")
    missing_tc = sorted(REQUIRED_TOOLCHAIN_KEYS - set(toolchain))
    if missing_tc:
        raise ValidationError(f"campos obrigatorios ausentes em toolchain: {missing_tc}")

    metrics = data["metrics"]
    if not isinstance(metrics, dict):
        raise ValidationError("metrics deve ser um objeto JSON")
    unknown_metrics = sorted(set(metrics) - ALLOWED_NSIGHT_METRICS)
    if unknown_metrics:
        raise ValidationError(f"metricas desconhecidas em perfil Nsight: {unknown_metrics}")
    missing_metrics = [m for m in REQUIRED_NSIGHT_METRICS if m not in metrics]
    if missing_metrics:
        raise ValidationError(
            f"metricas obrigatorias de roofline ausentes em {NSIGHT_PROFILE_SCHEMA}: {missing_metrics}"
        )
    has_sm_throughput = "sm_throughput_pct" in metrics and metrics["sm_throughput_pct"] is not None
    for metric_name, raw_val in metrics.items():
        if metric_name == "achieved_tflops" and raw_val is None and has_sm_throughput:
            continue
        if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
            raise ValidationError(f"metrics.{metric_name} deve ser numero finito")
        val = float(raw_val)
        if not math.isfinite(val):
            raise ValidationError(f"metrics.{metric_name} deve ser numero finito")
        if val < 0.0:
            raise ValidationError(f"metrics.{metric_name} nao pode ser negativo: {val}")
        if metric_name in PERCENT_NSIGHT_METRICS and val > 100.0:
            raise ValidationError(f"metrics.{metric_name} deve estar no intervalo [0, 100]: {val}")

    artifacts = data["artifacts"]
    if not isinstance(artifacts, dict):
        raise ValidationError("artifacts deve ser um objeto JSON")
    unknown_artifacts = sorted(set(artifacts) - ALLOWED_NSIGHT_ARTIFACT_KEYS)
    if unknown_artifacts:
        raise ValidationError(f"chaves desconhecidas em artifacts: {unknown_artifacts}")
    missing_artifacts = [k for k in REQUIRED_NSIGHT_ARTIFACT_KEYS if k not in artifacts]
    if missing_artifacts:
        raise ValidationError(f"artefatos obrigatorios ausentes em artifacts: {missing_artifacts}")
    _validate_relative_artifact("ncu_report", artifacts["ncu_report"], ".ncu-rep")
    _validate_relative_artifact("nsys_report", artifacts["nsys_report"], ".nsys-rep")
    if "ncu_csv" in artifacts and artifacts["ncu_csv"] is not None:
        _validate_relative_artifact("ncu_csv", artifacts["ncu_csv"], ".csv")
    if "nsys_stats" in artifacts and artifacts["nsys_stats"] is not None:
        _validate_relative_artifact("nsys_stats", artifacts["nsys_stats"], ".txt")
    return data


def load_strict_nsight_profile(path: Path) -> dict[str, Any]:
    """Carrega e valida de forma fail-closed um JSON externo no schema arkhe-nsight-profile/v1."""
    if not path.is_file():
        raise ValidationError(f"perfil Nsight nao encontrado: {path}")
    raw = path.read_text(encoding="utf-8")
    data = parse_strict_json(raw)
    return validate_nsight_profile(data)


def collect_environment(output_dir: Path) -> dict[str, Any]:
    disk = shutil.disk_usage(output_dir)
    try:
        git_sha = subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=10,
        ).strip()
    except (OSError, subprocess.SubprocessError):
        git_sha = "UNKNOWN"
    return {
        "schema": "arkhe-gpu-environment/v1",
        "collected_at_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_commit": git_sha,
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "cpu_count": os.cpu_count() or 0,
        "disk_free_bytes": disk.free,
        "disk_total_bytes": disk.total,
        "gpu": probe_gpu(),
        "gpu_topology": probe_gpu_topology(),
        "optional_runtimes": detect_python_packages(),
        "toolchain": probe_toolchain(),
    }


def verify_benchmark_files(manifest: dict[str, Any] | GpuEvalManifest) -> list[dict[str, Any]]:
    raw_benchmarks: Any
    if isinstance(manifest, GpuEvalManifest):
        raw_benchmarks = list(manifest.benchmarks)
    elif isinstance(manifest, dict):
        raw_benchmarks = manifest.get("benchmarks")
    else:
        raise ValidationError("manifesto deve ser um objeto JSON ou GpuEvalManifest")

    benchmark_paths = _validate_benchmark_paths(raw_benchmarks)
    results: list[dict[str, Any]] = []
    for idx, rel in enumerate(benchmark_paths):
        _, target = _resolve_confined_repo_path(rel, field_name=f"benchmarks[{idx}]")
        if not target.is_file():
            raise ValidationError(f"benchmark listado no manifesto nao encontrado: {rel}")
        line_count = sum(
            1 for line in target.read_text(encoding="utf-8").splitlines() if line.strip()
        )
        results.append(
            {
                "path": rel,
                "sha256": sha256_file(target),
                "entries": line_count,
            }
        )
    return results


def write_manifest_sha256(output_dir: Path, names: list[str]) -> Path:
    manifest_file = output_dir / "MANIFEST.sha256"
    lines = ["# MANIFEST.sha256 — arkhe-gpu-validation"]
    for name in sorted(names):
        p = output_dir / name
        lines.append(f"{sha256_file(p)}  {name}")
    manifest_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return manifest_file


def load_triton_matmul_module() -> Any:
    """Carrega ops/gpu/kernels/triton_matmul.py de forma fail-closed."""
    if not TRITON_MATMUL_PATH.is_file():
        raise ValidationError(
            f"FAIL_CLOSED: modulo Triton matmul nao encontrado: {TRITON_MATMUL_PATH}"
        )
    spec = importlib.util.spec_from_file_location("arkhe_triton_matmul", TRITON_MATMUL_PATH)
    if spec is None or spec.loader is None:
        raise ValidationError(
            f"FAIL_CLOSED: nao foi possivel carregar especificacao do modulo: {TRITON_MATMUL_PATH}"
        )
    module = importlib.util.module_from_spec(spec)
    sys.modules["arkhe_triton_matmul"] = module
    spec.loader.exec_module(module)
    return module


def run_triton_matmul_parity(
    m: int,
    n: int,
    k: int,
    *,
    seed: int = 42,
    atol: float = 1e-3,
    rtol: float = 1e-3,
    cuda_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Executa e valida o contrato canonico arkhe-gpu-kernel-parity/v1 para triton_matmul."""
    module = load_triton_matmul_module()
    if not hasattr(module, "run_triton_parity"):
        raise ValidationError("FAIL_CLOSED: modulo Triton matmul sem run_triton_parity")
    try:
        record = module.run_triton_parity(
            m,
            n,
            k,
            seed=seed,
            atol=atol,
            rtol=rtol,
            cuda_result=cuda_result,
        )
    except (RuntimeError, ValueError) as exc:
        raise ValidationError(f"falha na execucao do kernel Triton: {exc}") from exc
    if not isinstance(record, dict) or record.get("backend") != "triton":
        raise ValidationError("saida do kernel Triton invalida ou com backend inesperado")
    record["kernel_sha256"] = sha256_file(TRITON_MATMUL_PATH)
    return validate_kernel_parity_record(record, require_verified=True)


def _parse_numeric_str(raw: str) -> float | None:
    cleaned = raw.strip().replace(",", "").replace("%", "")
    if not cleaned:
        return None
    try:
        value = float(cleaned)
    except ValueError:
        return None
    return value if math.isfinite(value) else None


def _normalize_clock_to_hz(value: float, unit: str) -> float:
    lowered = unit.strip().lower()
    if "ghz" in lowered or "cycle/nsecond" in lowered or "cycle/ns" in lowered:
        return value * 1e9
    if "mhz" in lowered or "cycle/usecond" in lowered or "cycle/us" in lowered:
        return value * 1e6
    if "khz" in lowered or "cycle/msecond" in lowered or "cycle/ms" in lowered:
        return value * 1e3
    return value


def check_ncu_profiling_permissions(
    nvidia_params_path: Path = Path("/proc/driver/nvidia/params"),
    *,
    euid: int | None = None,
) -> dict[str, Any]:
    """Verifica preflight de permissao de contadores de GPU (ERR_NVGPUCTRPERM)."""
    if not nvidia_params_path.is_file():
        return {
            "allowed": True,
            "checked": False,
            "reason": "parametros do driver NVIDIA indisponiveis neste host",
        }
    try:
        raw_params = nvidia_params_path.read_text(encoding="utf-8")
    except OSError as exc:
        return {
            "allowed": True,
            "checked": False,
            "reason": f"nao foi possivel ler {nvidia_params_path}: {exc}",
        }
    match = re.search(r"^\s*RmProfilingAdminOnly\s*:\s*(\d+)\s*$", raw_params, re.MULTILINE)
    if not match:
        return {
            "allowed": True,
            "checked": True,
            "reason": "RmProfilingAdminOnly nao declarado no driver",
        }
    restricted = int(match.group(1)) != 0
    effective_uid = euid if euid is not None else (os.geteuid() if hasattr(os, "geteuid") else 0)
    if restricted and effective_uid != 0:
        return {
            "allowed": False,
            "checked": True,
            "reason": (
                "ERR_NVGPUCTRPERM: contadores de performance NVIDIA restritos a root "
                "(RmProfilingAdminOnly=1); configure NVreg_RestrictProfilingToAdminUsers=0 "
                "no modulo nvidia do host para perfilar sem root"
            ),
        }
    return {"allowed": True, "checked": True, "reason": "ok"}


def _record_ncu_metric(
    parsed: dict[str, float | None],
    metric_name: str,
    raw_val: str,
    unit: str,
) -> bool:
    """Registra uma metrica NCU normalizada e indica se `achieved_tflops` foi explicito."""
    canonical = NCU_METRIC_ALIASES.get(metric_name)
    if not canonical:
        return False
    val = _parse_numeric_str(raw_val)
    if val is None:
        return False
    norm_unit = unit.strip().lower()
    if canonical == "achieved_tflops":
        if "gflop" in norm_unit:
            val /= 1000.0
        parsed[canonical] = round(val, 4)
        return True
    if canonical == "sm_clock_hz":
        parsed[canonical] = round(_normalize_clock_to_hz(val, norm_unit), 4)
        return False
    parsed[canonical] = round(val, 4)
    return False


def _finalize_ncu_kernel_metrics(
    parsed: dict[str, float | None],
    *,
    explicit_achieved_tflops: bool,
    sm_clock_hz: float | None,
) -> dict[str, float | None]:
    ffma_val = parsed.get("ffma_per_cycle")
    if not explicit_achieved_tflops and ffma_val is not None:
        clock_hz = parsed.get("sm_clock_hz")
        effective_clock_hz = clock_hz if clock_hz is not None else sm_clock_hz
        if effective_clock_hz is not None and effective_clock_hz > 0.0:
            tflops = float(ffma_val) * 2.0 * float(effective_clock_hz) / 1e12
            parsed["achieved_tflops"] = round(tflops, 4)
        else:
            parsed["achieved_tflops"] = None
    elif "achieved_tflops" not in parsed and parsed.get("sm_throughput_pct") is not None:
        parsed["achieved_tflops"] = None
    return parsed


def parse_ncu_csv_metrics(
    csv_text: str,
    *,
    sm_clock_hz: float | None = None,
    kernel_filter: str | None = None,
) -> dict[str, float | None]:
    """Extrai metricas roofline obrigatorias da saida CSV de `ncu --import <report> --csv`."""
    if sm_clock_hz is not None and (
        isinstance(sm_clock_hz, bool)
        or not isinstance(sm_clock_hz, (int, float))
        or not math.isfinite(float(sm_clock_hz))
        or float(sm_clock_hz) <= 0.0
    ):
        raise ValidationError(f"sm_clock_hz invalido: {sm_clock_hz!r}")

    compiled_filter: re.Pattern[str] | None = None
    if kernel_filter is not None:
        if not isinstance(kernel_filter, str) or not kernel_filter.strip():
            raise ValidationError(f"kernel_filter invalido: {kernel_filter!r}")
        try:
            compiled_filter = re.compile(kernel_filter)
        except re.error as exc:
            raise ValidationError(
                f"kernel_filter regex invalido ({kernel_filter!r}): {exc}"
            ) from exc

    lines = [
        line
        for line in csv_text.splitlines()
        if line.strip() and not line.lstrip().startswith("==")
    ]
    if not lines:
        if compiled_filter is not None:
            raise ValidationError(
                f"FAIL_CLOSED: nenhum kernel NCU correspondeu ao filtro {kernel_filter!r}"
            )
        return {}
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    if not reader.fieldnames:
        if compiled_filter is not None:
            raise ValidationError(
                f"FAIL_CLOSED: nenhum kernel NCU correspondeu ao filtro {kernel_filter!r}"
            )
        return {}

    fieldnames_set = {name.strip() for name in reader.fieldnames if name}
    grouped: dict[tuple[str, str], dict[str, float | None]] = {}
    explicit_tflops_by_kernel: dict[tuple[str, str], bool] = {}

    if "Metric Name" in fieldnames_set or "metric_name" in fieldnames_set:
        for row in reader:
            kernel_id = (row.get("ID") or "0").strip() or "0"
            kernel_name = (row.get("Kernel Name") or row.get("kernel_name") or "").strip()
            kernel_key = (kernel_id, kernel_name)
            metric_name = (row.get("Metric Name") or row.get("metric_name") or "").strip()
            raw_val = row.get("Metric Value") or row.get("metric_value") or ""
            unit = row.get("Metric Unit") or row.get("metric_unit") or ""
            bucket = grouped.setdefault(kernel_key, {})
            if _record_ncu_metric(bucket, metric_name, raw_val, unit):
                explicit_tflops_by_kernel[kernel_key] = True
    else:
        metric_columns = [
            col for col in reader.fieldnames if col and col.strip() in NCU_METRIC_ALIASES
        ]
        if metric_columns:
            rows = list(reader)
            units_by_col: dict[str, str] = {}
            data_rows = rows
            if rows:
                first_id = (rows[0].get("ID") or "").strip()
                first_name = (
                    rows[0].get("Kernel Name") or rows[0].get("kernel_name") or ""
                ).strip()
                if not first_id and not first_name:
                    units_by_col = {col: (rows[0].get(col) or "").strip() for col in metric_columns}
                    data_rows = rows[1:]
            for idx, row in enumerate(data_rows):
                kernel_id = (row.get("ID") or str(idx)).strip() or str(idx)
                kernel_name = (row.get("Kernel Name") or row.get("kernel_name") or "").strip()
                kernel_key = (kernel_id, kernel_name)
                bucket = grouped.setdefault(kernel_key, {})
                for col in metric_columns:
                    raw_val = row.get(col) or ""
                    if _record_ncu_metric(bucket, col.strip(), raw_val, units_by_col.get(col, "")):
                        explicit_tflops_by_kernel[kernel_key] = True

    finalized_kernels: list[tuple[int, tuple[str, str], dict[str, float | None]]] = []
    for idx, (kernel_key, bucket) in enumerate(grouped.items()):
        if not bucket:
            continue
        finalized = _finalize_ncu_kernel_metrics(
            bucket,
            explicit_achieved_tflops=explicit_tflops_by_kernel.get(kernel_key, False),
            sm_clock_hz=sm_clock_hz,
        )
        finalized_kernels.append((idx, kernel_key, finalized))

    if not finalized_kernels:
        if compiled_filter is not None:
            raise ValidationError(
                f"FAIL_CLOSED: nenhum kernel NCU correspondeu ao filtro {kernel_filter!r}"
            )
        return {}

    if compiled_filter is not None:
        for _idx, (kernel_id, kernel_name), metrics in finalized_kernels:
            if compiled_filter.search(kernel_name) or compiled_filter.search(kernel_id):
                return metrics
        raise ValidationError(
            f"FAIL_CLOSED: nenhum kernel NCU correspondeu ao filtro {kernel_filter!r}"
        )

    def _kernel_rank(
        item: tuple[int, tuple[str, str], dict[str, float | None]],
    ) -> tuple[int, float, float, int]:
        idx, _key, metrics = item
        required_coverage = sum(1 for m in REQUIRED_NSIGHT_METRICS if m in metrics)
        sm_tp = metrics.get("sm_throughput_pct")
        tflops = metrics.get("achieved_tflops")
        return (
            required_coverage,
            float(sm_tp) if sm_tp is not None else -1.0,
            float(tflops) if tflops is not None else -1.0,
            -idx,
        )

    _, _, selected_metrics = max(finalized_kernels, key=_kernel_rank)
    return selected_metrics


def parse_nsys_stats_metrics(stats_text: str) -> dict[str, float]:
    """Extrai `kernel_launch_overhead_us` da saida de `nsys profile --stats=true`."""
    parsed: dict[str, float] = {}
    explicit_re = re.compile(r"kernel_launch_overhead_us\s*[:=,]\s*([0-9]+(?:\.[0-9]+)?)")
    for line in stats_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = explicit_re.search(stripped)
        if match:
            val = _parse_numeric_str(match.group(1))
            if val is not None:
                parsed["kernel_launch_overhead_us"] = round(val, 4)
                return parsed
        if "cudaLaunchKernel" in stripped:
            # Formato tipico de tabela nsys cuda_api_sum:
            # Time (%)  Total Time (ns)  Num Calls  Avg (ns)  Med (ns)  Min (ns)  Max (ns)  StdDev (ns)  Name
            tokens = stripped.split()
            numeric_tokens = [_parse_numeric_str(tok) for tok in tokens]
            nums = [n for n in numeric_tokens if n is not None]
            if len(nums) >= 4:
                avg_val = nums[3]
                lowered = stats_text.lower()
                if "avg (ms)" in lowered:
                    avg_us = avg_val * 1000.0
                elif "avg (us)" in lowered or "avg (µs)" in lowered:
                    avg_us = avg_val
                else:
                    avg_us = avg_val / 1000.0
                parsed["kernel_launch_overhead_us"] = round(avg_us, 4)
                return parsed
    return parsed


def run_nsight_profiling(
    output_dir: Path,
    env: dict[str, Any],
    profile_cmd: list[str] | None,
    *,
    ncu_kernel_filter: str | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Executa profiling deterministico fail-closed com `ncu` (-o + --import --csv) e `nsys profile --stats=true`."""
    toolchain = env.get("toolchain", {})
    missing_tools = [
        tool for tool in ("ncu", "nsys") if not toolchain.get(tool, {}).get("available")
    ]
    if missing_tools:
        raise ValidationError(
            f"FAIL_CLOSED: ferramentas NVIDIA Nsight ausentes fora de dry-run: {missing_tools}"
        )
    if not env.get("gpu", {}).get("available"):
        reason = env.get("gpu", {}).get("reason", "desconhecido")
        raise ValidationError(
            f"FAIL_CLOSED: GPU NVIDIA indisponivel para profiling Nsight: {reason}"
        )

    ncu_perm = check_ncu_profiling_permissions()
    if not ncu_perm["allowed"]:
        raise ValidationError(f"FAIL_CLOSED: {ncu_perm['reason']}")

    ncu_bin = toolchain["ncu"]["path"]
    nsys_bin = toolchain["nsys"]["path"]
    target_cmd = list(profile_cmd) if profile_cmd else list(DEFAULT_PROFILE_CMD)

    ncu_base = output_dir / "profile"
    ncu_report = output_dir / "profile.ncu-rep"
    nsys_base = output_dir / "profile"
    nsys_report = output_dir / "profile.nsys-rep"

    # Passo 1: captura binaria do relatorio .ncu-rep (sem --csv, pois -o suprime tabela CSV no stdout).
    ncu_invocation = [
        ncu_bin,
        "--set",
        "full",
        "--force-overwrite",
        "-o",
        str(ncu_base),
        *target_cmd,
    ]
    try:
        ncu_proc = subprocess.run(
            ncu_invocation,
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValidationError(f"FAIL_CLOSED: falha ao executar ncu: {exc}") from exc
    if ncu_proc.returncode != 0:
        detail = (ncu_proc.stderr or ncu_proc.stdout).strip() or f"exit={ncu_proc.returncode}"
        if "ERR_NVGPUCTRPERM" in f"{ncu_proc.stderr}\n{ncu_proc.stdout}":
            raise ValidationError(
                "FAIL_CLOSED: ncu bloqueado por ERR_NVGPUCTRPERM; "
                "configure NVreg_RestrictProfilingToAdminUsers=0 no modulo nvidia do host "
                f"({detail})"
            )
        raise ValidationError(f"FAIL_CLOSED: ncu retornou erro ({ncu_proc.returncode}): {detail}")
    if not ncu_report.is_file():
        raise ValidationError(
            f"FAIL_CLOSED: artefato obrigatorio nao gerado pelo ncu: {ncu_report.name}"
        )

    # Passo 2: exportacao CSV deterministica a partir do .ncu-rep gerado.
    ncu_export_invocation = [
        ncu_bin,
        "--import",
        str(ncu_report),
        "--csv",
        "--page",
        "raw",
    ]
    try:
        ncu_export_proc = subprocess.run(
            ncu_export_invocation,
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValidationError(f"FAIL_CLOSED: falha ao executar ncu --import: {exc}") from exc
    if ncu_export_proc.returncode != 0:
        detail = (
            ncu_export_proc.stderr or ncu_export_proc.stdout
        ).strip() or f"exit={ncu_export_proc.returncode}"
        raise ValidationError(
            f"FAIL_CLOSED: ncu --import retornou erro ({ncu_export_proc.returncode}): {detail}"
        )
    if not ncu_export_proc.stdout.strip():
        raise ValidationError("FAIL_CLOSED: ncu --import nao produziu saida CSV")

    nsys_invocation = [
        nsys_bin,
        "profile",
        "--stats=true",
        "--force-overwrite=true",
        "-o",
        str(nsys_base),
        *target_cmd,
    ]
    try:
        nsys_proc = subprocess.run(
            nsys_invocation,
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValidationError(f"FAIL_CLOSED: falha ao executar nsys: {exc}") from exc
    if nsys_proc.returncode != 0:
        detail = (nsys_proc.stderr or nsys_proc.stdout).strip() or f"exit={nsys_proc.returncode}"
        raise ValidationError(f"FAIL_CLOSED: nsys retornou erro ({nsys_proc.returncode}): {detail}")
    if not nsys_report.is_file():
        raise ValidationError(
            f"FAIL_CLOSED: artefato obrigatorio nao gerado pelo nsys: {nsys_report.name}"
        )

    emitted_artifacts: list[str] = [ncu_report.name, nsys_report.name]
    artifacts_map: dict[str, str] = {
        "ncu_report": ncu_report.name,
        "nsys_report": nsys_report.name,
    }
    ncu_csv_path = output_dir / "ncu-metrics.csv"
    ncu_csv_path.write_text(ncu_export_proc.stdout, encoding="utf-8")
    artifacts_map["ncu_csv"] = ncu_csv_path.name
    emitted_artifacts.append(ncu_csv_path.name)
    if nsys_proc.stdout.strip():
        nsys_stats_path = output_dir / "nsys-stats.txt"
        nsys_stats_path.write_text(nsys_proc.stdout, encoding="utf-8")
        artifacts_map["nsys_stats"] = nsys_stats_path.name
        emitted_artifacts.append(nsys_stats_path.name)

    metrics = parse_ncu_csv_metrics(
        ncu_export_proc.stdout,
        kernel_filter=ncu_kernel_filter,
    )
    metrics.update(parse_nsys_stats_metrics(nsys_proc.stdout))

    profile_payload: dict[str, Any] = {
        "schema": NSIGHT_PROFILE_SCHEMA,
        "authority": False,
        "capability_demonstrated": False,
        "agi_established": False,
        "collected_at_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "toolchain": toolchain,
        "gpu": env["gpu"],
        "command": target_cmd,
        "metrics": metrics,
        "artifacts": artifacts_map,
    }
    validate_nsight_profile(profile_payload)
    profile_json_path = output_dir / "nsight-profile.json"
    write_strict_json(profile_json_path, profile_payload)
    emitted_artifacts.append(profile_json_path.name)
    return profile_payload, emitted_artifacts


def execute(
    mode: str,
    output_dir: Path,
    manifest_path: Path | None,
    model_path: Path | None,
    nsight_profile_path: Path | None = None,
    *,
    kernel_m: int = 129,
    kernel_n: int = 131,
    kernel_k: int = 67,
    require_gpu_backends: bool = False,
    nsight: bool = False,
    profile_cmd: list[str] | None = None,
    ncu_kernel_filter: str | None = None,
    nccl_collective_path: Path | None = None,
    min_overlap_ratio: float = DEFAULT_MIN_OVERLAP_RATIO,
    max_straggler_ratio: float = DEFAULT_MAX_STRAGGLER_RATIO,
) -> int:
    if mode not in ALLOWED_MODES:
        raise ValidationError(f"modo invalido: {mode!r} (permitidos: {ALLOWED_MODES})")
    output_dir.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()

    env = collect_environment(output_dir)
    write_strict_json(output_dir / "environment.json", env)
    emitted = ["environment.json"]

    nccl_report = default_nccl_collective_report()
    if nccl_collective_path is not None:
        nccl_data = load_strict_nccl_collective(
            nccl_collective_path,
            min_overlap_ratio=min_overlap_ratio,
            max_straggler_ratio=max_straggler_ratio,
        )
        max_observed_straggler = max(
            float(op["max_rank_ms"]) / float(op["median_rank_ms"])
            for op in nccl_data["collectives"].values()
        )
        nccl_report = {
            "provided": True,
            "validated": True,
            "schema": nccl_data["schema"],
            "world_size": nccl_data["world_size"],
            "overlap_ratio": float(nccl_data["overlap_ratio"]),
            "max_straggler_ratio": round(max_observed_straggler, 4),
            "collectives": sorted(nccl_data["collectives"]),
            "sha256": sha256_file(nccl_collective_path),
        }
    summary: dict[str, Any] = {
        "schema": "arkhe-gpu-run-summary/v1",
        "mode": mode,
        "status": "OK",
        "authority": False,
        "capability_demonstrated": False,
        "agi_established": False,
        "gpu_available": env["gpu"]["available"],
        "gpu_topology_interconnect": env["gpu_topology"]["interconnect_class"],
        "model_verified": False,
        "benchmarks": [],
        "toolchain": {
            tool: {
                "available": info["available"],
                "version": info["version"],
            }
            for tool, info in env["toolchain"].items()
        },
        "nccl_collective": nccl_report,
    }

    if nsight_profile_path is not None:
        nsight_data = load_strict_nsight_profile(nsight_profile_path)
        summary["nsight_profile"] = nsight_profile_path.name
        summary["nsight_schema"] = nsight_data["schema"]
        summary["nsight_profile_sha256"] = sha256_file(nsight_profile_path)

    if mode == "kernel-parity":
        parity_suite = run_kernel_parity_suite(
            output_dir,
            m=kernel_m,
            n=kernel_n,
            k=kernel_k,
            require_gpu_backends=require_gpu_backends,
            env=env,
        )
        write_strict_json(output_dir / "kernel-parity.json", parity_suite)
        emitted.append("kernel-parity.json")
        summary["kernel_parity_schema"] = KERNEL_PARITY_SCHEMA
        summary["kernel_parity_backends"] = [r["backend"] for r in parity_suite["records"]]
        summary["gpu_kernels_verified"] = parity_suite["gpu_kernels_verified"]
        summary["status"] = (
            "KERNEL_PARITY_VERIFIED"
            if parity_suite["gpu_kernels_verified"]
            else "KERNEL_PARITY_CPU_REF_ONLY"
        )
    elif mode in ("dry-run", "run") or (mode == "profile" and manifest_path is not None):
        if manifest_path is None:
            raise ValidationError(f"--manifest e obrigatorio no modo {mode}")
        manifest = load_strict_manifest(manifest_path)
        summary["manifest_schema"] = manifest["schema"]
        summary["manifest_sha256"] = sha256_file(manifest_path)
        summary["benchmarks"] = verify_benchmark_files(manifest)

        if model_path is not None:
            if not model_path.is_file():
                raise ValidationError(f"modelo nao encontrado: {model_path}")
            actual_sha = sha256_file(model_path)
            if actual_sha != manifest["expected_weights_sha256"]:
                raise ValidationError(
                    f"divergencia SHA-256 do modelo: esperado {manifest['expected_weights_sha256']}, obtido {actual_sha}"
                )
            summary["model_verified"] = True
            summary["model_sha256"] = actual_sha
        elif mode == "run":
            raise ValidationError("--model e obrigatorio no modo run")

        if mode in ("run", "profile"):
            if not env["gpu"]["available"]:
                raise ValidationError(f"GPU NVIDIA indisponivel: {env['gpu']['reason']}")
            max_vram = max((g["memory_total_mb"] for g in env["gpu"]["gpus"]), default=0)
            if max_vram < manifest["min_gpu_vram_mb"]:
                raise ValidationError(
                    f"VRAM insuficiente: disponivel={max_vram}MB, exigido={manifest['min_gpu_vram_mb']}MB"
                )
            summary["max_gpu_vram_mb"] = max_vram
            summary["status"] = "READY_FOR_GRADED_EXECUTION"
        else:
            summary["status"] = "DRY_RUN_VALIDATED"
    elif mode == "probe":
        summary["status"] = "PROBE_COMPLETE"

    run_nsight = mode == "profile" or nsight
    if run_nsight:
        summary["nsight_requested"] = True
        if mode == "dry-run":
            summary["nsight_skipped_dry_run"] = True
        else:
            _, nsight_artifacts = run_nsight_profiling(
                output_dir,
                env,
                profile_cmd,
                ncu_kernel_filter=ncu_kernel_filter,
            )
            emitted.extend(nsight_artifacts)
            summary["nsight_profile"] = "nsight-profile.json"
            summary["nsight_schema"] = NSIGHT_PROFILE_SCHEMA
            if mode == "profile":
                summary["status"] = "PROFILE_COMPLETE"

    summary["elapsed_seconds"] = round(time.monotonic() - started, 4)
    write_strict_json(output_dir / "run-summary.json", summary)
    emitted.append("run-summary.json")
    write_manifest_sha256(output_dir, emitted)
    print(json.dumps(summary, indent=2, ensure_ascii=False, allow_nan=False))
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=ALLOWED_MODES, default="probe")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument("--model", type=Path, default=None)
    parser.add_argument(
        "--nsight-profile",
        type=Path,
        default=None,
        help="Valida um arquivo JSON externo no schema canonico arkhe-nsight-profile/v1.",
    )
    parser.add_argument("--kernel-m", type=int, default=129)
    parser.add_argument("--kernel-n", type=int, default=131)
    parser.add_argument("--kernel-k", type=int, default=67)
    parser.add_argument("--require-gpu", action="store_true")
    parser.add_argument(
        "--nsight",
        action="store_true",
        help="Ativa coleta Nsight (ncu e nsys); falha fail-closed fora de dry-run se ausentes.",
    )
    parser.add_argument(
        "--profile-cmd",
        type=str,
        default=None,
        help="Comando alvo para profiling com ncu/nsys (separado via shlex).",
    )
    parser.add_argument(
        "--ncu-kernel-filter",
        type=str,
        default=None,
        help="Filtro regex/substring opcional para selecionar o kernel alvo no CSV do ncu.",
    )
    parser.add_argument(
        "--nccl-collective",
        type=Path,
        default=None,
        help="Relatorio JSON externo no contrato arkhe-nccl-collective/v1 para validacao fail-closed.",
    )
    parser.add_argument(
        "--nccl-min-overlap-ratio",
        type=float,
        default=DEFAULT_MIN_OVERLAP_RATIO,
        help="Piso minimo para overlap_ratio em [0.0, 1.0].",
    )
    parser.add_argument(
        "--nccl-max-straggler-ratio",
        type=float,
        default=DEFAULT_MAX_STRAGGLER_RATIO,
        help="Teto maximo fail-closed para straggler_ratio (max_rank_ms / median_rank_ms).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    cmd = shlex.split(args.profile_cmd) if args.profile_cmd else None
    try:
        return execute(
            args.mode,
            args.output_dir.resolve(),
            args.manifest,
            args.model,
            args.nsight_profile,
            kernel_m=args.kernel_m,
            kernel_n=args.kernel_n,
            kernel_k=args.kernel_k,
            require_gpu_backends=args.require_gpu,
            nsight=args.nsight,
            profile_cmd=cmd,
            ncu_kernel_filter=args.ncu_kernel_filter,
            nccl_collective_path=args.nccl_collective,
            min_overlap_ratio=args.nccl_min_overlap_ratio,
            max_straggler_ratio=args.nccl_max_straggler_ratio,
        )
    except ValidationError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
