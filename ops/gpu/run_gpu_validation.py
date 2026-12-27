"""Runner fail-closed e autocontido (stdlib) para validacao do arkhe-chain em GPU alugada.

Modos:
  - dry-run: valida manifesto, hardware probe e integridade do pacote sem exigir GPU nem modelo real.
  - probe:   coleta inventario de hardware (nvidia-smi, CPU, memoria, disco, runtimes Python).
  - run:     exige GPU NVIDIA disponivel, VRAM minima do manifesto e modelo com SHA-256 exato;
             emite pacote de evidencias com MANIFEST.sha256 e capability_demonstrated=false.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import importlib.util
import json
import math
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
ALLOWED_MODES = ("dry-run", "probe", "run")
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
        "path": spec.origin,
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
            "reason": f"{tool} nao encontrado",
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
        return {
            "available": False,
            "path": binary,
            "version": None,
            "reason": proc.stderr.strip() or f"exit={proc.returncode}",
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


def execute(
    mode: str,
    output_dir: Path,
    manifest_path: Path | None,
    model_path: Path | None,
    nsight_summary_path: Path | None = None,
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

    if mode in ("dry-run", "run"):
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

        if mode == "run":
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
    else:
        summary["status"] = "PROBE_COMPLETE"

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
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        return execute(
            args.mode,
            args.output_dir.resolve(),
            args.manifest,
            args.model,
            args.nsight_summary,
        )
    except ValidationError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
