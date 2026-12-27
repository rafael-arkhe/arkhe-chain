"""Runner fail-closed e autocontido (stdlib) para validacao do arkhe-chain em GPU alugada.

Modos:
  - dry-run: valida manifesto, hardware probe e integridade do pacote sem exigir GPU nem modelo real.
  - probe:   coleta inventario de hardware (nvidia-smi, CPU, memoria, disco, runtimes Python, toolchain CUDA/Triton/Nsight).
  - run:     exige GPU NVIDIA disponivel, VRAM minima do manifesto e modelo com SHA-256 exato;
             emite pacote de evidencias com MANIFEST.sha256 e capability_demonstrated=false.
  - profile: executa profiling deterministico fail-closed com NVIDIA Nsight (ncu e nsys),
             emitindo nsight-profile.json (arkhe-nsight-profile/v1) e artefatos .ncu-rep/.nsys-rep
             cobertos por MANIFEST.sha256.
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
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
TRITON_MATMUL_PATH = Path(__file__).resolve().parent / "kernels" / "triton_matmul.py"
ALLOWED_MODES = ("dry-run", "probe", "run", "profile")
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
    )
)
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
REQUIRED_TOOLCHAIN_KEYS = frozenset((*TOOLCHAIN_BINARIES, "triton"))
NCU_METRIC_ALIASES: dict[str, str] = {
    "sm_occupancy_pct": "sm_occupancy_pct",
    "sm__warps_active.avg.pct_of_peak_sustained_active": "sm_occupancy_pct",
    "dram_throughput_pct": "dram_throughput_pct",
    "gpu__dram_throughput.avg.pct_of_peak_sustained_elapsed": "dram_throughput_pct",
    "dram__throughput.avg.pct_of_peak_sustained_elapsed": "dram_throughput_pct",
    "achieved_tflops": "achieved_tflops",
    "sm__sass_thread_inst_executed_op_ffma_pred_on.sum.per_cycle_elapsed": "achieved_tflops",
    "warp_stall_long_scoreboard_pct": "warp_stall_long_scoreboard_pct",
    "smsp__warp_issue_stalled_long_scoreboard_per_warp_active.pct": "warp_stall_long_scoreboard_pct",
}
DEFAULT_PROFILE_CMD: tuple[str, ...] = (
    sys.executable,
    "-c",
    "import torch; x = torch.randn((1024, 1024), device='cuda'); _ = x @ x; torch.cuda.synchronize()",
)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
TOOLCHAIN_TOOLS = ("triton", "nvcc", "ncu", "nsys")
NSIGHT_SUMMARY_SCHEMA = "arkhe-nsight-summary/v1"
ALLOWED_NSIGHT_PROFILERS = frozenset(("nsys", "ncu", "nsys+ncu"))
REQUIRED_NSIGHT_SUMMARY_KEYS = (
    "schema",
    "profiler",
    "tool_version",
    "report_sha256",
    "kernel_count",
    "total_gpu_time_ms",
)
ALLOWED_NSIGHT_SUMMARY_KEYS = frozenset(
    (
        *REQUIRED_NSIGHT_SUMMARY_KEYS,
        "nvtx_ranges",
        "top_kernels",
        "achieved_occupancy_pct",
        "sm_efficiency_pct",
        "dram_throughput_pct",
        "collected_at_utc",
        "notes",
    )
)
ALLOWED_NSIGHT_KERNEL_KEYS = frozenset(("name", "duration_ms"))
KERNEL_PARITY_SCHEMA = "arkhe-gpu-kernel-parity/v1"
KERNEL_PARITY_STATUSES = frozenset(
    (
        "PARITY_PASSED",
        "PARITY_FAILED",
        "SKIPPED_NO_CUDA",
        "SKIPPED_NO_TRITON",
    )
)
REQUIRED_KERNEL_PARITY_KEYS = (
    "schema",
    "authority",
    "capability_demonstrated",
    "agi_established",
    "kernel_name",
    "backend",
    "status",
    "dtype",
    "atol",
    "rtol",
    "shapes",
    "autotune_configs",
    "reason",
)
ALLOWED_KERNEL_PARITY_KEYS = frozenset(
    (
        *REQUIRED_KERNEL_PARITY_KEYS,
        "selected_config",
        "device_name",
        "triton_version",
        "torch_version",
    )
)
REQUIRED_KERNEL_SHAPE_KEYS = frozenset(("m", "n", "k", "max_abs_err", "max_rel_err", "passed"))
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


class ValidationError(RuntimeError):
    """Erro fail-closed emitido durante validacao de manifesto, hardware ou modelo."""


def _reject_non_finite_constant(value: str) -> Any:
    raise ValidationError(f"valor JSON nao finito: {value}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValidationError(f"chave JSON duplicada: {key!r}")
        obj[key] = value
    return obj


def parse_strict_json(raw: str) -> Any:
    try:
        return json.loads(
            raw,
            parse_constant=_reject_non_finite_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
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


def load_strict_manifest(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ValidationError(f"manifesto nao encontrado: {path}")
    raw = path.read_text(encoding="utf-8")
    data = parse_strict_json(raw)
    if not isinstance(data, dict):
        raise ValidationError("manifesto deve ser um objeto JSON")
    unknown = sorted(set(data) - ALLOWED_MANIFEST_KEYS)
    if unknown:
        raise ValidationError(f"campos desconhecidos no manifesto: {unknown}")
    missing = [k for k in REQUIRED_MANIFEST_KEYS if k not in data]
    if missing:
        raise ValidationError(f"campos obrigatorios ausentes no manifesto: {missing}")
    if data["schema"] != "arkhe-gpu-eval-manifest/v1":
        raise ValidationError(f"schema nao suportado: {data['schema']!r}")
    if data["authority"] is not False:
        raise ValidationError("manifesto deve declarar authority=false")
    expected_sha = data["expected_weights_sha256"]
    if (
        not isinstance(expected_sha, str)
        or not SHA256_RE.match(expected_sha)
        or expected_sha == "0" * 64
    ):
        raise ValidationError("expected_weights_sha256 invalido ou nulo")
    min_vram = data["min_gpu_vram_mb"]
    if not isinstance(min_vram, int) or isinstance(min_vram, bool) or min_vram <= 0:
        raise ValidationError("min_gpu_vram_mb deve ser inteiro positivo")
    budget = data["budget"]
    if not isinstance(budget, dict):
        raise ValidationError("budget deve ser um objeto JSON")
    unknown_budget = sorted(set(budget) - ALLOWED_BUDGET_KEYS)
    if unknown_budget:
        raise ValidationError(f"campos desconhecidos em budget: {unknown_budget}")
    for key in ("max_tokens", "output_cap", "max_wall_clock_seconds"):
        val = budget.get(key)
        if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
            raise ValidationError(f"budget.{key} deve ser inteiro positivo")
    if budget["output_cap"] > budget["max_tokens"]:
        raise ValidationError("budget.output_cap nao pode exceder budget.max_tokens")
    ep = data["epistemic_limits"]
    if not isinstance(ep, dict):
        raise ValidationError("epistemic_limits deve ser um objeto JSON")
    unknown_ep = sorted(set(ep) - ALLOWED_EPISTEMIC_LIMITS_KEYS)
    if unknown_ep:
        raise ValidationError(f"campos desconhecidos em epistemic_limits: {unknown_ep}")
    if ep.get("agi_established") is not False:
        raise ValidationError("epistemic_limits.agi_established deve ser false neste runner")
    return data


def _is_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _is_non_negative_finite_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0.0
    )


def validate_kernel_parity_report(report: dict[str, Any]) -> dict[str, Any]:
    """Valida de forma fail-closed um relatorio no contrato arkhe-gpu-kernel-parity/v1."""
    if not isinstance(report, dict):
        raise ValidationError("relatorio de paridade de kernel deve ser um objeto JSON")
    unknown = sorted(set(report) - ALLOWED_KERNEL_PARITY_KEYS)
    if unknown:
        raise ValidationError(f"campos desconhecidos em kernel-parity: {unknown}")
    missing = [k for k in REQUIRED_KERNEL_PARITY_KEYS if k not in report]
    if missing:
        raise ValidationError(f"campos obrigatorios ausentes em kernel-parity: {missing}")
    if report["schema"] != KERNEL_PARITY_SCHEMA:
        raise ValidationError(f"schema de paridade nao suportado: {report['schema']!r}")
    for flag in ("authority", "capability_demonstrated", "agi_established"):
        if report[flag] is not False:
            raise ValidationError(f"kernel-parity.{flag} deve ser false")
    for text_field in ("kernel_name", "backend", "dtype", "reason"):
        val = report[text_field]
        if not isinstance(val, str) or not val.strip():
            raise ValidationError(f"kernel-parity.{text_field} deve ser string nao vazia")
    status = report["status"]
    if status not in KERNEL_PARITY_STATUSES:
        raise ValidationError(f"status de paridade invalido: {status!r}")
    if not _is_non_negative_finite_number(report["atol"]):
        raise ValidationError("kernel-parity.atol deve ser numero finito nao negativo")
    if not _is_non_negative_finite_number(report["rtol"]):
        raise ValidationError("kernel-parity.rtol deve ser numero finito nao negativo")

    autotune_configs = report["autotune_configs"]
    if not isinstance(autotune_configs, list) or not autotune_configs:
        raise ValidationError("kernel-parity.autotune_configs deve ser lista nao vazia")
    seen_configs: set[tuple[int, ...]] = set()
    for idx, cfg in enumerate(autotune_configs):
        if not isinstance(cfg, dict):
            raise ValidationError(f"autotune_configs[{idx}] deve ser objeto JSON")
        if set(cfg) != REQUIRED_AUTOTUNE_CONFIG_KEYS:
            raise ValidationError(f"chaves invalidas em autotune_configs[{idx}]: {sorted(cfg)}")
        for key in REQUIRED_AUTOTUNE_CONFIG_KEYS:
            if not _is_positive_int(cfg[key]):
                raise ValidationError(f"autotune_configs[{idx}].{key} deve ser inteiro positivo")
        sig = tuple(cfg[k] for k in sorted(REQUIRED_AUTOTUNE_CONFIG_KEYS))
        if sig in seen_configs:
            raise ValidationError(f"configuracao de autotune duplicada no indice {idx}")
        seen_configs.add(sig)

    shapes = report["shapes"]
    if not isinstance(shapes, list):
        raise ValidationError("kernel-parity.shapes deve ser uma lista")
    for idx, entry in enumerate(shapes):
        if not isinstance(entry, dict):
            raise ValidationError(f"shapes[{idx}] deve ser objeto JSON")
        if set(entry) != REQUIRED_KERNEL_SHAPE_KEYS:
            raise ValidationError(f"chaves invalidas em shapes[{idx}]: {sorted(entry)}")
        for dim in ("m", "n", "k"):
            if not _is_positive_int(entry[dim]):
                raise ValidationError(f"shapes[{idx}].{dim} deve ser inteiro positivo")
        if not isinstance(entry["passed"], bool):
            raise ValidationError(f"shapes[{idx}].passed deve ser booleano")
        for err_key in ("max_abs_err", "max_rel_err"):
            err_val = entry[err_key]
            if err_val is not None and not _is_non_negative_finite_number(err_val):
                raise ValidationError(
                    f"shapes[{idx}].{err_key} deve ser finito nao negativo ou null"
                )

    if status == "PARITY_PASSED":
        if not shapes:
            raise ValidationError("PARITY_PASSED exige ao menos uma forma validada")
        for idx, entry in enumerate(shapes):
            if entry["passed"] is not True:
                raise ValidationError(f"PARITY_PASSED inconsistente com shapes[{idx}].passed=false")
            if entry["max_abs_err"] is None or entry["max_rel_err"] is None:
                raise ValidationError(f"PARITY_PASSED exige erros numericos em shapes[{idx}]")
    elif status == "PARITY_FAILED":
        if not shapes or all(entry["passed"] is True for entry in shapes):
            raise ValidationError("PARITY_FAILED exige ao menos uma forma com passed=false")
    else:
        if any(entry["passed"] is True for entry in shapes):
            raise ValidationError(f"{status} nao pode reportar shapes com passed=true")
    return report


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


def detect_python_packages() -> dict[str, bool]:
    pkgs = ("torch", "jax", "llama_cpp", "transformers", "vllm", "triton")
    return {name: importlib.util.find_spec(name) is not None for name in pkgs}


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


def detect_cuda_toolchain() -> dict[str, dict[str, Any]]:
    return probe_toolchain()


def default_nsight_summary_report() -> dict[str, Any]:
    return {
        "provided": False,
        "validated": False,
        "schema": None,
        "profiler": None,
        "sha256": None,
    }


def _is_finite_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def load_strict_nsight_summary(path: Path) -> dict[str, Any]:
    """Carrega e valida de forma fail-closed um JSON externo de resumo Nsight."""
    if not path.is_file():
        raise ValidationError(f"resumo Nsight nao encontrado: {path}")
    raw = path.read_text(encoding="utf-8")
    data = parse_strict_json(raw)
    if not isinstance(data, dict):
        raise ValidationError("resumo Nsight deve ser um objeto JSON")
    unknown = sorted(set(data) - ALLOWED_NSIGHT_SUMMARY_KEYS)
    if unknown:
        raise ValidationError(f"campos desconhecidos no resumo Nsight: {unknown}")
    missing = [k for k in REQUIRED_NSIGHT_SUMMARY_KEYS if k not in data]
    if missing:
        raise ValidationError(f"campos obrigatorios ausentes no resumo Nsight: {missing}")
    if data["schema"] != NSIGHT_SUMMARY_SCHEMA:
        raise ValidationError(f"schema de resumo Nsight nao suportado: {data['schema']!r}")
    if data["profiler"] not in ALLOWED_NSIGHT_PROFILERS:
        raise ValidationError(
            f"profiler Nsight invalido: {data['profiler']!r} (permitidos: {sorted(ALLOWED_NSIGHT_PROFILERS)})"
        )
    tool_version = data["tool_version"]
    if not isinstance(tool_version, str) or not tool_version.strip():
        raise ValidationError("tool_version do resumo Nsight deve ser string nao vazia")
    report_sha = data["report_sha256"]
    if not isinstance(report_sha, str) or not SHA256_RE.match(report_sha) or report_sha == "0" * 64:
        raise ValidationError("report_sha256 do resumo Nsight invalido ou nulo")
    kernel_count = data["kernel_count"]
    if not isinstance(kernel_count, int) or isinstance(kernel_count, bool) or kernel_count < 0:
        raise ValidationError("kernel_count do resumo Nsight deve ser inteiro nao negativo")
    total_gpu_time_ms = data["total_gpu_time_ms"]
    if not _is_finite_number(total_gpu_time_ms) or float(total_gpu_time_ms) < 0.0:
        raise ValidationError("total_gpu_time_ms do resumo Nsight deve ser numero finito >= 0")

    if "nvtx_ranges" in data:
        nvtx_ranges = data["nvtx_ranges"]
        if not isinstance(nvtx_ranges, list) or any(
            not isinstance(item, str) or not item.strip() for item in nvtx_ranges
        ):
            raise ValidationError(
                "nvtx_ranges do resumo Nsight deve ser lista de strings nao vazias"
            )

    if "top_kernels" in data:
        top_kernels = data["top_kernels"]
        if not isinstance(top_kernels, list):
            raise ValidationError("top_kernels do resumo Nsight deve ser uma lista")
        for idx, kernel in enumerate(top_kernels):
            if not isinstance(kernel, dict):
                raise ValidationError(f"top_kernels[{idx}] deve ser um objeto JSON")
            unknown_kernel = sorted(set(kernel) - ALLOWED_NSIGHT_KERNEL_KEYS)
            if unknown_kernel:
                raise ValidationError(
                    f"campos desconhecidos em top_kernels[{idx}]: {unknown_kernel}"
                )
            k_name = kernel.get("name")
            k_dur = kernel.get("duration_ms")
            if not isinstance(k_name, str) or not k_name.strip():
                raise ValidationError(f"top_kernels[{idx}].name deve ser string nao vazia")
            if not _is_finite_number(k_dur) or float(k_dur) < 0.0:
                raise ValidationError(f"top_kernels[{idx}].duration_ms deve ser numero finito >= 0")

    for pct_key in ("achieved_occupancy_pct", "sm_efficiency_pct", "dram_throughput_pct"):
        if pct_key in data:
            pct_val = data[pct_key]
            if not _is_finite_number(pct_val) or not (0.0 <= float(pct_val) <= 100.0):
                raise ValidationError(f"{pct_key} do resumo Nsight deve estar entre 0 e 100")

    if "collected_at_utc" in data:
        collected = data["collected_at_utc"]
        if not isinstance(collected, str) or not collected.strip():
            raise ValidationError("collected_at_utc do resumo Nsight deve ser string nao vazia")

    if "notes" in data and not isinstance(data["notes"], str):
        raise ValidationError("notes do resumo Nsight deve ser string")

    return data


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
    unknown_metrics = sorted(set(metrics) - set(REQUIRED_NSIGHT_METRICS))
    if unknown_metrics:
        raise ValidationError(f"metricas desconhecidas em perfil Nsight: {unknown_metrics}")
    missing_metrics = [m for m in REQUIRED_NSIGHT_METRICS if m not in metrics]
    if missing_metrics:
        raise ValidationError(
            f"metricas obrigatorias de roofline ausentes em {NSIGHT_PROFILE_SCHEMA}: {missing_metrics}"
        )
    for metric_name in REQUIRED_NSIGHT_METRICS:
        raw_val = metrics[metric_name]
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
        "optional_runtimes": detect_python_packages(),
        "toolchain": probe_toolchain(),
    }


def verify_benchmark_files(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for rel in manifest["benchmarks"]:
        target = REPO_ROOT / rel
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


def run_triton_matmul_parity(*, require_gpu: bool = False, seed: int = 42) -> dict[str, Any]:
    """Executa e valida o contrato arkhe-gpu-kernel-parity/v1 para triton_matmul."""
    module = load_triton_matmul_module()
    if not hasattr(module, "run_parity_check"):
        raise ValidationError("FAIL_CLOSED: modulo Triton matmul sem run_parity_check")
    try:
        report = module.run_parity_check(seed=seed, require_gpu=require_gpu)
    except (RuntimeError, ValueError) as exc:
        raise ValidationError(str(exc)) from exc
    return validate_kernel_parity_report(report)


def _parse_numeric_str(raw: str) -> float | None:
    cleaned = raw.strip().replace(",", "").replace("%", "")
    if not cleaned:
        return None
    try:
        value = float(cleaned)
    except ValueError:
        return None
    return value if math.isfinite(value) else None


def parse_ncu_csv_metrics(csv_text: str) -> dict[str, float]:
    """Extrai metricas roofline obrigatorias da saida CSV de `ncu --set full --csv`."""
    lines = [
        line
        for line in csv_text.splitlines()
        if line.strip() and not line.lstrip().startswith("==")
    ]
    if not lines:
        return {}
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    if not reader.fieldnames:
        return {}
    parsed: dict[str, float] = {}
    for row in reader:
        metric_name = (row.get("Metric Name") or row.get("metric_name") or "").strip()
        canonical = NCU_METRIC_ALIASES.get(metric_name)
        if not canonical:
            continue
        raw_val = row.get("Metric Value") or row.get("metric_value") or ""
        val = _parse_numeric_str(raw_val)
        if val is None:
            continue
        unit = (row.get("Metric Unit") or row.get("metric_unit") or "").strip().lower()
        if canonical == "achieved_tflops" and "gflop" in unit:
            val /= 1000.0
        parsed[canonical] = round(val, 4)
    return parsed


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
) -> tuple[dict[str, Any], list[str]]:
    """Executa profiling deterministico fail-closed com `ncu --set full --csv` e `nsys profile --stats=true`."""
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

    ncu_bin = toolchain["ncu"]["path"]
    nsys_bin = toolchain["nsys"]["path"]
    target_cmd = list(profile_cmd) if profile_cmd else list(DEFAULT_PROFILE_CMD)

    ncu_base = output_dir / "profile"
    ncu_report = output_dir / "profile.ncu-rep"
    nsys_base = output_dir / "profile"
    nsys_report = output_dir / "profile.nsys-rep"

    ncu_invocation = [
        ncu_bin,
        "--set",
        "full",
        "--csv",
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
        raise ValidationError(f"FAIL_CLOSED: ncu retornou erro ({ncu_proc.returncode}): {detail}")
    if not ncu_report.is_file():
        raise ValidationError(
            f"FAIL_CLOSED: artefato obrigatorio nao gerado pelo ncu: {ncu_report.name}"
        )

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
    if ncu_proc.stdout.strip():
        ncu_csv_path = output_dir / "ncu-metrics.csv"
        ncu_csv_path.write_text(ncu_proc.stdout, encoding="utf-8")
        artifacts_map["ncu_csv"] = ncu_csv_path.name
        emitted_artifacts.append(ncu_csv_path.name)
    if nsys_proc.stdout.strip():
        nsys_stats_path = output_dir / "nsys-stats.txt"
        nsys_stats_path.write_text(nsys_proc.stdout, encoding="utf-8")
        artifacts_map["nsys_stats"] = nsys_stats_path.name
        emitted_artifacts.append(nsys_stats_path.name)

    metrics = parse_ncu_csv_metrics(ncu_proc.stdout)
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
    nsight_summary_path: Path | None = None,
    *,
    kernel_parity: bool = False,
    nsight: bool = False,
    profile_cmd: list[str] | None = None,
) -> int:
    if mode not in ALLOWED_MODES:
        raise ValidationError(f"modo invalido: {mode!r} (permitidos: {ALLOWED_MODES})")
    output_dir.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()

    env = collect_environment(output_dir)
    write_strict_json(output_dir / "environment.json", env)
    emitted = ["environment.json"]

    nsight_report = default_nsight_summary_report()
    if nsight_summary_path is not None:
        nsight_data = load_strict_nsight_summary(nsight_summary_path)
        nsight_report = {
            "provided": True,
            "validated": True,
            "schema": nsight_data["schema"],
            "profiler": nsight_data["profiler"],
            "tool_version": nsight_data["tool_version"],
            "report_sha256": nsight_data["report_sha256"],
            "kernel_count": nsight_data["kernel_count"],
            "total_gpu_time_ms": nsight_data["total_gpu_time_ms"],
            "nvtx_ranges": nsight_data.get("nvtx_ranges", []),
            "sha256": sha256_file(nsight_summary_path),
        }

    summary: dict[str, Any] = {
        "schema": "arkhe-gpu-run-summary/v1",
        "mode": mode,
        "status": "OK",
        "authority": False,
        "capability_demonstrated": False,
        "agi_established": False,
        "gpu_available": env["gpu"]["available"],
        "model_verified": False,
        "benchmarks": [],
        "toolchain": {
            tool: {
                "available": info["available"],
                "version": info["version"],
            }
            for tool, info in env["toolchain"].items()
        },
        "nsight_summary": nsight_report,
    }

    parity_seed = 42
    if mode in ("dry-run", "run") or (mode == "profile" and manifest_path is not None):
        if manifest_path is None:
            raise ValidationError(f"--manifest e obrigatorio no modo {mode}")
        manifest = load_strict_manifest(manifest_path)
        parity_seed = int(manifest["seed"])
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

    if kernel_parity:
        parity_report = run_triton_matmul_parity(require_gpu=(mode == "run"), seed=parity_seed)
        write_strict_json(output_dir / "kernel-parity.json", parity_report)
        emitted.append("kernel-parity.json")
        summary["kernel_parity"] = {
            "schema": parity_report["schema"],
            "kernel_name": parity_report["kernel_name"],
            "status": parity_report["status"],
        }
        if mode == "run" and parity_report["status"] != "PARITY_PASSED":
            raise ValidationError(
                f"FAIL_CLOSED: paridade do kernel Triton falhou: {parity_report['status']} ({parity_report['reason']})"
            )

    run_nsight = mode == "profile" or nsight
    if run_nsight:
        summary["nsight_requested"] = True
        if mode == "dry-run":
            summary["nsight_skipped_dry_run"] = True
        else:
            _, nsight_artifacts = run_nsight_profiling(output_dir, env, profile_cmd)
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
    parser.add_argument("--nsight-summary", type=Path, default=None)
    parser.add_argument(
        "--kernel-parity",
        action="store_true",
        help="Executa e valida o contrato arkhe-gpu-kernel-parity/v1 para triton_matmul.",
    )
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
            args.nsight_summary,
            kernel_parity=args.kernel_parity,
            nsight=args.nsight,
            profile_cmd=cmd,
        )
    except ValidationError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
