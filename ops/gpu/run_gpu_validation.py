"""Runner fail-closed e autocontido (stdlib) para validacao do arkhe-chain em GPU alugada.

Modos:
  - dry-run:       valida manifesto, hardware probe e integridade do pacote sem exigir GPU nem modelo real.
  - probe:         coleta inventario de hardware (nvidia-smi, CPU, memoria, disco, runtimes Python).
  - run:           exige GPU NVIDIA disponivel, VRAM minima do manifesto e modelo com SHA-256 exato;
                   emite pacote de evidencias com MANIFEST.sha256 e capability_demonstrated=false.
  - kernel-parity: executa a suite de paridade de kernels Stage 2 (arkhe-gpu-kernel-parity/v1)
                   e valida registros de forma fail-closed contra referencia CPU/PyTorch.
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
ALLOWED_MODES = ("dry-run", "probe", "run", "kernel-parity")
KERNEL_PARITY_SCHEMA = "arkhe-gpu-kernel-parity/v1"
ALLOWED_KERNEL_BACKENDS = ("cuda", "triton", "cpu-ref")
ALLOWED_REFERENCE_BACKENDS = ("cpu-ref", "torch", "cuda")
CUDA_KERNEL_PATH = Path(__file__).resolve().parent / "kernels" / "tiled_matmul.cu"
TRITON_KERNEL_PATH = Path(__file__).resolve().parent / "kernels" / "triton_matmul.py"
REQUIRED_KERNEL_PARITY_KEYS = (
    "schema",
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
ALLOWED_KERNEL_PARITY_KEYS = frozenset(
    (
        *REQUIRED_KERNEL_PARITY_KEYS,
        "reference_backend",
        "latency_ms",
        "kernel_sha256",
        "autotune_config",
        "cuda_comparison",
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
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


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
    pkgs = ("torch", "triton", "jax", "llama_cpp", "transformers", "vllm")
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
    unknown = sorted(set(record) - ALLOWED_KERNEL_PARITY_KEYS)
    if unknown:
        raise ValidationError(f"campos desconhecidos em {KERNEL_PARITY_SCHEMA}: {unknown}")
    missing = [k for k in REQUIRED_KERNEL_PARITY_KEYS if k not in record]
    if missing:
        raise ValidationError(f"campos obrigatorios ausentes em {KERNEL_PARITY_SCHEMA}: {missing}")
    if record["schema"] != KERNEL_PARITY_SCHEMA:
        raise ValidationError(f"schema de paridade nao suportado: {record['schema']!r}")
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
        if not isinstance(ksha, str) or not SHA256_RE.match(ksha):
            raise ValidationError("kernel_sha256 deve ser SHA-256 hexadecimal valido")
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
    """Executa o kernel Triton triton_matmul.py e valida paridade contra PyTorch e CUDA."""
    if not TRITON_KERNEL_PATH.is_file():
        raise ValidationError(f"kernel Triton nao encontrado: {TRITON_KERNEL_PATH}")
    spec = importlib.util.spec_from_file_location("arkhe_triton_matmul", TRITON_KERNEL_PATH)
    if spec is None or spec.loader is None:
        raise ValidationError(f"nao foi possivel carregar modulo Triton: {TRITON_KERNEL_PATH}")
    triton_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(triton_mod)
    try:
        record = triton_mod.run_triton_parity(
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
    record["kernel_sha256"] = sha256_file(TRITON_KERNEL_PATH)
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
        and TRITON_KERNEL_PATH.is_file()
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


def execute(
    mode: str,
    output_dir: Path,
    manifest_path: Path | None,
    model_path: Path | None,
    *,
    kernel_m: int = 129,
    kernel_n: int = 131,
    kernel_k: int = 67,
    require_gpu_backends: bool = False,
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
    elif mode in ("dry-run", "run"):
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
    parser.add_argument("--kernel-m", type=int, default=129)
    parser.add_argument("--kernel-n", type=int, default=131)
    parser.add_argument("--kernel-k", type=int, default=67)
    parser.add_argument("--require-gpu", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        return execute(
            args.mode,
            args.output_dir.resolve(),
            args.manifest,
            args.model,
            kernel_m=args.kernel_m,
            kernel_n=args.kernel_n,
            kernel_k=args.kernel_k,
            require_gpu_backends=args.require_gpu,
        )
    except ValidationError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
