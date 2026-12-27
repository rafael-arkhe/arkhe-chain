"""Kernel Triton matmul (@triton.jit + @triton.autotune) e verificacao de paridade fail-closed.

Este modulo pode ser importado em ambientes apenas CPU (sem ``triton`` ou ``torch``):
as configuracoes de autotune e o contrato ``arkhe-gpu-kernel-parity/v1`` permanecem
inspecionaveis, enquanto a execucao em GPU exige CUDA + Triton ativos e falha de forma
fechada quando indisponiveis.

Compara latencia e paridade numerica contra PyTorch (``torch.matmul``) e, quando fornecido,
contra o registro do kernel CUDA (``ops/gpu/kernels/tiled_matmul.cu``).
"""

from __future__ import annotations

import math
from typing import Any

try:
    import triton
    import triton.language as tl

    TRITON_AVAILABLE = True
except ImportError:  # pragma: no cover - exercitado em ambientes sem triton
    triton = None  # type: ignore[assignment]
    tl = None  # type: ignore[assignment]
    TRITON_AVAILABLE = False

try:
    import torch

    TORCH_AVAILABLE = True
except ImportError:  # pragma: no cover - exercitado em ambientes sem torch
    torch = None  # type: ignore[assignment]
    TORCH_AVAILABLE = False

KERNEL_PARITY_SCHEMA = "arkhe-gpu-kernel-parity/v1"
KERNEL_NAME = "triton_matmul"
BACKEND = "triton"
DEFAULT_DTYPE = "float16"
DEFAULT_ATOL = 1e-2
DEFAULT_RTOL = 1e-2
DEFAULT_PARITY_SHAPES: tuple[tuple[int, int, int], ...] = (
    (64, 64, 64),
    (128, 256, 128),
    (137, 211, 97),
)

AUTOTUNE_CONFIG_SPECS: tuple[dict[str, int], ...] = (
    {
        "BLOCK_SIZE_M": 128,
        "BLOCK_SIZE_N": 128,
        "BLOCK_SIZE_K": 32,
        "GROUP_SIZE_M": 8,
        "num_stages": 3,
        "num_warps": 8,
    },
    {
        "BLOCK_SIZE_M": 64,
        "BLOCK_SIZE_N": 128,
        "BLOCK_SIZE_K": 32,
        "GROUP_SIZE_M": 8,
        "num_stages": 3,
        "num_warps": 4,
    },
    {
        "BLOCK_SIZE_M": 128,
        "BLOCK_SIZE_N": 64,
        "BLOCK_SIZE_K": 32,
        "GROUP_SIZE_M": 8,
        "num_stages": 3,
        "num_warps": 4,
    },
    {
        "BLOCK_SIZE_M": 128,
        "BLOCK_SIZE_N": 64,
        "BLOCK_SIZE_K": 32,
        "GROUP_SIZE_M": 8,
        "num_stages": 4,
        "num_warps": 4,
    },
    {
        "BLOCK_SIZE_M": 64,
        "BLOCK_SIZE_N": 128,
        "BLOCK_SIZE_K": 32,
        "GROUP_SIZE_M": 8,
        "num_stages": 4,
        "num_warps": 4,
    },
    {
        "BLOCK_SIZE_M": 64,
        "BLOCK_SIZE_N": 64,
        "BLOCK_SIZE_K": 32,
        "GROUP_SIZE_M": 8,
        "num_stages": 5,
        "num_warps": 2,
    },
)
AUTOTUNE_SEARCH_SPACE = AUTOTUNE_CONFIG_SPECS

SUPPORTED_DTYPES = ("float16", "bfloat16", "float32")
DTYPE_ELEMENT_SIZES: dict[str, int] = {
    "float16": 2,
    "bfloat16": 2,
    "float32": 4,
}
MAX_SHARED_MEM_BYTES_FP32 = 99 * 1024


def estimate_shared_mem_bytes(cfg: dict[str, int], element_size: int = 4) -> int:
    """Estima o uso de shared memory (bytes) de uma configuracao de autotune."""
    tile_m = int(cfg["BLOCK_SIZE_M"])
    tile_n = int(cfg["BLOCK_SIZE_N"])
    tile_k = int(cfg["BLOCK_SIZE_K"])
    num_stages = int(cfg["num_stages"])
    return (tile_m * tile_k + tile_k * tile_n) * int(element_size) * num_stages


def get_autotune_config_specs() -> list[dict[str, int]]:
    """Retorna copia defensiva das configuracoes de autotune do kernel Triton."""
    return [dict(cfg) for cfg in AUTOTUNE_CONFIG_SPECS]


def _build_triton_configs() -> list[Any]:
    if not TRITON_AVAILABLE:
        return []
    return [
        triton.Config(
            {
                "BLOCK_SIZE_M": cfg["BLOCK_SIZE_M"],
                "BLOCK_SIZE_N": cfg["BLOCK_SIZE_N"],
                "BLOCK_SIZE_K": cfg["BLOCK_SIZE_K"],
                "GROUP_SIZE_M": cfg["GROUP_SIZE_M"],
            },
            num_stages=cfg["num_stages"],
            num_warps=cfg["num_warps"],
        )
        for cfg in AUTOTUNE_CONFIG_SPECS
    ]


if TRITON_AVAILABLE:  # pragma: no cover - compilacao JIT requer triton instalado

    @triton.autotune(
        configs=_build_triton_configs(),
        key=["M", "N", "K"],
    )
    @triton.jit
    def _matmul_kernel(
        a_ptr,
        b_ptr,
        c_ptr,
        M,
        N,
        K,
        stride_am,
        stride_ak,
        stride_bk,
        stride_bn,
        stride_cm,
        stride_cn,
        BLOCK_SIZE_M: tl.constexpr,
        BLOCK_SIZE_N: tl.constexpr,
        BLOCK_SIZE_K: tl.constexpr,
        GROUP_SIZE_M: tl.constexpr,
    ) -> None:
        """Multiplicacao de matrizes C = A @ B em blocos com agrupamento L2."""
        pid = tl.program_id(axis=0)
        num_pid_m = tl.cdiv(M, BLOCK_SIZE_M)
        num_pid_n = tl.cdiv(N, BLOCK_SIZE_N)
        num_pid_in_group = GROUP_SIZE_M * num_pid_n
        group_id = pid // num_pid_in_group
        first_pid_m = group_id * GROUP_SIZE_M
        group_size_m = min(num_pid_m - first_pid_m, GROUP_SIZE_M)
        pid_m = first_pid_m + ((pid % num_pid_in_group) % group_size_m)
        pid_n = (pid % num_pid_in_group) // group_size_m

        offs_m = pid_m * BLOCK_SIZE_M + tl.arange(0, BLOCK_SIZE_M)
        offs_n = pid_n * BLOCK_SIZE_N + tl.arange(0, BLOCK_SIZE_N)
        offs_k = tl.arange(0, BLOCK_SIZE_K)

        a_ptrs = a_ptr + (offs_m[:, None] * stride_am + offs_k[None, :] * stride_ak)
        b_ptrs = b_ptr + (offs_k[:, None] * stride_bk + offs_n[None, :] * stride_bn)

        accumulator = tl.zeros((BLOCK_SIZE_M, BLOCK_SIZE_N), dtype=tl.float32)
        for k_tile in range(0, tl.cdiv(K, BLOCK_SIZE_K)):
            k_offs = k_tile * BLOCK_SIZE_K + offs_k
            a_mask = (offs_m[:, None] < M) & (k_offs[None, :] < K)
            b_mask = (k_offs[:, None] < K) & (offs_n[None, :] < N)
            a = tl.load(a_ptrs, mask=a_mask, other=0.0)
            b = tl.load(b_ptrs, mask=b_mask, other=0.0)
            accumulator = tl.dot(a, b, accumulator, input_precision="ieee")
            a_ptrs += BLOCK_SIZE_K * stride_ak
            b_ptrs += BLOCK_SIZE_K * stride_bk

        c = accumulator.to(c_ptr.dtype.element_ty)
        c_ptrs = c_ptr + stride_cm * offs_m[:, None] + stride_cn * offs_n[None, :]
        c_mask = (offs_m[:, None] < M) & (offs_n[None, :] < N)
        tl.store(c_ptrs, c, mask=c_mask)

else:
    _matmul_kernel = None

tiled_matmul_triton_kernel = _matmul_kernel


def generate_deterministic_tensors(m: int, n: int, k: int, seed: int = 42) -> tuple[Any, Any]:
    """Gera tensores CUDA float32 com fracoes diadicas identicas ao kernel CUDA e referencia CPU."""
    if not TORCH_AVAILABLE or not torch.cuda.is_available():
        raise RuntimeError(
            "PyTorch com GPU CUDA disponivel e obrigatorio para executar triton_matmul"
        )
    rows_a = torch.arange(m, device="cuda", dtype=torch.int64)[:, None]
    cols_a = torch.arange(k, device="cuda", dtype=torch.int64)[None, :]
    a = (torch.remainder(rows_a * 131 + cols_a * 17 + seed, 97) - 48).to(torch.float32) / 32.0

    rows_b = torch.arange(k, device="cuda", dtype=torch.int64)[:, None]
    cols_b = torch.arange(n, device="cuda", dtype=torch.int64)[None, :]
    b = (torch.remainder(rows_b * 53 + cols_b * 29 + seed, 89) - 44).to(torch.float32) / 32.0
    return a.contiguous(), b.contiguous()


def matmul(a: Any, b: Any) -> Any:
    """Executa C = A @ B via kernel Triton em GPU CUDA (fail-closed em CPU)."""
    if not TRITON_AVAILABLE or not TORCH_AVAILABLE or _matmul_kernel is None:
        raise RuntimeError(
            "FAIL_CLOSED: triton e torch sao obrigatorios para executar triton_matmul"
        )
    if not torch.cuda.is_available():
        raise RuntimeError("FAIL_CLOSED: GPU CUDA indisponivel para executar triton_matmul")
    if a.ndim != 2 or b.ndim != 2:
        raise ValueError("FAIL_CLOSED: matmul exige tensores 2D")
    if a.shape[1] != b.shape[0]:
        raise ValueError(
            f"FAIL_CLOSED: dimensoes incompativeis para matmul: {tuple(a.shape)} vs {tuple(b.shape)}"
        )
    if not a.is_cuda or not b.is_cuda:
        raise ValueError("FAIL_CLOSED: tensores de entrada devem estar em dispositivo CUDA")
    if a.dtype != b.dtype:
        raise ValueError(f"FAIL_CLOSED: dtypes divergentes: {a.dtype} vs {b.dtype}")

    a_contig = a.contiguous()
    b_contig = b.contiguous()
    m_dim, k_dim = a_contig.shape
    _, n_dim = b_contig.shape
    c = torch.empty((m_dim, n_dim), device=a_contig.device, dtype=a_contig.dtype)

    def _grid(meta: dict[str, int]) -> tuple[int]:
        return (
            triton.cdiv(m_dim, meta["BLOCK_SIZE_M"]) * triton.cdiv(n_dim, meta["BLOCK_SIZE_N"]),
        )

    _matmul_kernel[_grid](
        a_contig,
        b_contig,
        c,
        m_dim,
        n_dim,
        k_dim,
        a_contig.stride(0),
        a_contig.stride(1),
        b_contig.stride(0),
        b_contig.stride(1),
        c.stride(0),
        c.stride(1),
    )
    return c


def triton_matmul(a: Any, b: Any) -> Any:
    """Alias Stage 2 para matmul Triton com autotuning e mascaramento de borda."""
    return matmul(a, b)


def run_triton_parity(
    m: int,
    n: int,
    k: int,
    *,
    seed: int = 42,
    atol: float = 1e-3,
    rtol: float = 1e-3,
    iters: int = 10,
    cuda_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Executa Triton matmul, valida paridade contra torch.matmul e compara com CUDA."""
    if not TORCH_AVAILABLE or not TRITON_AVAILABLE or _matmul_kernel is None:
        raise RuntimeError("pacotes torch e triton sao obrigatorios para paridade Triton")
    if not torch.cuda.is_available():
        raise RuntimeError("GPU CUDA indisponivel para paridade Triton")
    if m <= 0 or n <= 0 or k <= 0 or iters <= 0:
        raise ValueError("M, N, K e iters devem ser inteiros positivos")

    a, b = generate_deterministic_tensors(m, n, k, seed=seed)

    # Aquecimento e selecao do autotuner
    c_triton = triton_matmul(a, b)
    c_torch = torch.matmul(a, b)
    torch.cuda.synchronize()

    ev_start = torch.cuda.Event(enable_timing=True)
    ev_stop = torch.cuda.Event(enable_timing=True)
    ev_start.record()
    for _ in range(iters):
        c_triton = triton_matmul(a, b)
    ev_stop.record()
    torch.cuda.synchronize()
    triton_ms = max(float(ev_start.elapsed_time(ev_stop)) / float(iters), 1e-9)

    ev_ref_start = torch.cuda.Event(enable_timing=True)
    ev_ref_stop = torch.cuda.Event(enable_timing=True)
    ev_ref_start.record()
    for _ in range(iters):
        c_torch = torch.matmul(a, b)
    ev_ref_stop.record()
    torch.cuda.synchronize()
    torch_ms = max(float(ev_ref_start.elapsed_time(ev_ref_stop)) / float(iters), 1e-9)

    diff = (c_triton - c_torch).abs()
    max_abs_err = float(diff.max().item())
    all_finite = bool(
        torch.isfinite(c_triton).all().item() and torch.isfinite(c_torch).all().item()
    )
    all_close = bool(torch.allclose(c_triton, c_torch, atol=atol, rtol=rtol))
    verified = all_finite and all_close and math.isfinite(max_abs_err) and (max_abs_err <= atol)

    best_cfg = getattr(_matmul_kernel, "best_config", None)
    if best_cfg is not None:
        kwargs = dict(best_cfg.kwargs)
        tile_m = int(kwargs.get("BLOCK_SIZE_M", 64))
        tile_n = int(kwargs.get("BLOCK_SIZE_N", 64))
        tile_k = int(kwargs.get("BLOCK_SIZE_K", 32))
        num_warps = int(getattr(best_cfg, "num_warps", 4))
        num_stages = int(getattr(best_cfg, "num_stages", 2))
    else:
        tile_m, tile_n, tile_k, num_warps, num_stages = 64, 64, 32, 4, 2

    elem_size = int(a.element_size())
    shared_mem_bytes = (tile_m * tile_k + tile_k * tile_n) * elem_size * num_stages
    avg_s = triton_ms * 1e-3
    flops = 2.0 * m * n * k
    bytes_moved = float(elem_size) * (m * k + k * n + m * n)

    record: dict[str, Any] = {
        "schema": KERNEL_PARITY_SCHEMA,
        "backend": "triton",
        "reference_backend": "torch",
        "M": m,
        "N": n,
        "K": k,
        "tile_m": tile_m,
        "tile_n": tile_n,
        "tile_k": tile_k,
        "shared_mem_bytes": shared_mem_bytes,
        "atol": atol,
        "rtol": rtol,
        "max_abs_err": max_abs_err,
        "tflops": round(flops / (avg_s * 1e12), 8),
        "gb_s": round(bytes_moved / (avg_s * 1e9), 6),
        "latency_ms": round(triton_ms, 6),
        "verified": verified,
        "autotune_config": {
            "BLOCK_SIZE_M": tile_m,
            "BLOCK_SIZE_N": tile_n,
            "BLOCK_SIZE_K": tile_k,
            "num_warps": num_warps,
            "num_stages": num_stages,
            "torch_matmul_latency_ms": round(torch_ms, 6),
        },
    }

    if cuda_result is not None:
        cuda_ms = float(cuda_result.get("latency_ms", 0.0))
        record["cuda_comparison"] = {
            "cuda_latency_ms": cuda_ms,
            "triton_latency_ms": round(triton_ms, 6),
            "speedup_vs_cuda": round(cuda_ms / triton_ms, 4) if cuda_ms > 0.0 else 0.0,
            "cuda_max_abs_err": float(cuda_result.get("max_abs_err", 0.0)),
            "triton_max_abs_err": max_abs_err,
        }

    return record


def _validate_parity_inputs(
    shapes: tuple[tuple[int, int, int], ...] | list[tuple[int, int, int]],
    dtype: str,
    atol: float,
    rtol: float,
) -> list[tuple[int, int, int]]:
    if dtype not in SUPPORTED_DTYPES:
        raise ValueError(f"dtype nao suportado: {dtype!r} (permitidos: {SUPPORTED_DTYPES})")
    if isinstance(atol, bool) or not math.isfinite(atol) or atol < 0.0:
        raise ValueError(f"atol invalido: {atol!r}")
    if isinstance(rtol, bool) or not math.isfinite(rtol) or rtol < 0.0:
        raise ValueError(f"rtol invalido: {rtol!r}")
    normalized: list[tuple[int, int, int]] = []
    for shape in shapes:
        if len(shape) != 3:
            raise ValueError(f"forma invalida (esperado trio M, N, K): {shape!r}")
        m_dim, n_dim, k_dim = shape
        for dim in (m_dim, n_dim, k_dim):
            if not isinstance(dim, int) or isinstance(dim, bool) or dim <= 0:
                raise ValueError(f"dimensao deve ser inteiro positivo: {shape!r}")
        normalized.append((m_dim, n_dim, k_dim))
    if not normalized:
        raise ValueError("shapes nao pode ser vazio")
    return normalized


def _skipped_report(
    *,
    status: str,
    reason: str,
    shapes: list[tuple[int, int, int]],
    dtype: str,
    atol: float,
    rtol: float,
) -> dict[str, Any]:
    report: dict[str, Any] = {
        "schema": KERNEL_PARITY_SCHEMA,
        "authority": False,
        "capability_demonstrated": False,
        "agi_established": False,
        "kernel_name": KERNEL_NAME,
        "backend": BACKEND,
        "status": status,
        "dtype": dtype,
        "atol": float(atol),
        "rtol": float(rtol),
        "shapes": [
            {
                "m": m_dim,
                "n": n_dim,
                "k": k_dim,
                "max_abs_err": None,
                "max_rel_err": None,
                "passed": False,
            }
            for m_dim, n_dim, k_dim in shapes
        ],
        "autotune_configs": get_autotune_config_specs(),
        "reason": reason,
    }
    if TRITON_AVAILABLE and getattr(triton, "__version__", None):
        report["triton_version"] = str(triton.__version__)
    if TORCH_AVAILABLE and getattr(torch, "__version__", None):
        report["torch_version"] = str(torch.__version__)
    return report


def run_parity_check(
    *,
    shapes: tuple[tuple[int, int, int], ...] | list[tuple[int, int, int]] = DEFAULT_PARITY_SHAPES,
    dtype: str = DEFAULT_DTYPE,
    atol: float = DEFAULT_ATOL,
    rtol: float = DEFAULT_RTOL,
    seed: int = 42,
    require_gpu: bool = False,
) -> dict[str, Any]:
    """Executa verificacao de paridade do kernel Triton contra torch.matmul.

    Retorna um relatorio estrito no contrato ``arkhe-gpu-kernel-parity/v1``.
    Em ambientes sem Triton ou CUDA, falha de forma fechada quando ``require_gpu=True``
    ou emite relatorio explicito ``SKIPPED_NO_TRITON`` / ``SKIPPED_NO_CUDA`` caso contrario.
    """
    normalized_shapes = _validate_parity_inputs(shapes, dtype, atol, rtol)

    if not TRITON_AVAILABLE or not TORCH_AVAILABLE:
        reason = "triton ou torch nao instalado neste ambiente"
        if require_gpu:
            raise RuntimeError(f"FAIL_CLOSED: {reason}")
        return _skipped_report(
            status="SKIPPED_NO_TRITON",
            reason=reason,
            shapes=normalized_shapes,
            dtype=dtype,
            atol=atol,
            rtol=rtol,
        )

    if not torch.cuda.is_available():
        reason = "GPU CUDA indisponivel para execucao do kernel Triton"
        if require_gpu:
            raise RuntimeError(f"FAIL_CLOSED: {reason}")
        return _skipped_report(
            status="SKIPPED_NO_CUDA",
            reason=reason,
            shapes=normalized_shapes,
            dtype=dtype,
            atol=atol,
            rtol=rtol,
        )

    torch_dtype = getattr(torch, dtype)
    torch.manual_seed(seed)
    torch.cuda.manual_seed_all(seed)

    results: list[dict[str, Any]] = []
    all_passed = True
    for m_dim, n_dim, k_dim in normalized_shapes:
        a = torch.randn((m_dim, k_dim), device="cuda", dtype=torch_dtype)
        b = torch.randn((k_dim, n_dim), device="cuda", dtype=torch_dtype)
        triton_out = matmul(a, b)
        ref_out = torch.matmul(a, b)
        diff = (triton_out - ref_out).abs()
        max_abs_err = float(diff.max().item())
        max_rel_err = float((diff / (ref_out.abs() + 1e-8)).max().item())
        finite = bool(torch.isfinite(triton_out).all().item())
        passed = bool(finite and torch.allclose(triton_out, ref_out, atol=atol, rtol=rtol))
        if not passed:
            all_passed = False
        results.append(
            {
                "m": m_dim,
                "n": n_dim,
                "k": k_dim,
                "max_abs_err": max_abs_err,
                "max_rel_err": max_rel_err,
                "passed": passed,
            }
        )

    report: dict[str, Any] = {
        "schema": KERNEL_PARITY_SCHEMA,
        "authority": False,
        "capability_demonstrated": False,
        "agi_established": False,
        "kernel_name": KERNEL_NAME,
        "backend": BACKEND,
        "status": "PARITY_PASSED" if all_passed else "PARITY_FAILED",
        "dtype": dtype,
        "atol": float(atol),
        "rtol": float(rtol),
        "shapes": results,
        "autotune_configs": get_autotune_config_specs(),
        "reason": (
            "paridade numerica validada contra torch.matmul"
            if all_passed
            else "divergencia numerica acima da tolerancia contra torch.matmul"
        ),
        "device_name": str(torch.cuda.get_device_name(0)),
        "triton_version": str(getattr(triton, "__version__", "unknown")),
        "torch_version": str(getattr(torch, "__version__", "unknown")),
    }
    best_cfg = getattr(_matmul_kernel, "best_config", None)
    if best_cfg is not None:
        report["selected_config"] = str(best_cfg)
    return report
