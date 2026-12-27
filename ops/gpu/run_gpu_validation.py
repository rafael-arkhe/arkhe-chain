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
TRITON_MATMUL_PATH = Path(__file__).resolve().parent / "kernels" / "triton_matmul.py"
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
    pkgs = ("torch", "triton", "jax", "llama_cpp", "transformers", "vllm")
    return {name: importlib.util.find_spec(name) is not None for name in pkgs}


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


def execute(
    mode: str,
    output_dir: Path,
    manifest_path: Path | None,
    model_path: Path | None,
    *,
    kernel_parity: bool = False,
) -> int:
    if mode not in ALLOWED_MODES:
        raise ValidationError(f"modo invalido: {mode!r} (permitidos: {ALLOWED_MODES})")
    output_dir.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()

    env = collect_environment(output_dir)
    write_strict_json(output_dir / "environment.json", env)
    emitted = ["environment.json"]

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
    }

    if mode in ("dry-run", "run"):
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
        parity_seed = 42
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
        "--kernel-parity",
        action="store_true",
        help="Executa e valida o contrato arkhe-gpu-kernel-parity/v1 para triton_matmul.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        return execute(
            args.mode,
            args.output_dir.resolve(),
            args.manifest,
            args.model,
            kernel_parity=args.kernel_parity,
        )
    except ValidationError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
