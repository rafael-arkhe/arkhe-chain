"""Kernel Triton Stage 2: multiplicacao matricial em blocos com @triton.autotune e @triton.jit.

Contrato de saida: arkhe-gpu-kernel-parity/v1.
Compara latencia e paridade numerica contra PyTorch (torch.matmul) e, quando fornecido,
contra o registro do kernel CUDA (ops/gpu/kernels/tiled_matmul.cu).
"""

from __future__ import annotations

import math
from typing import Any

try:
    import torch
except ImportError:  # pragma: no cover - ambiente CPU sem torch
    torch = None  # type: ignore[assignment]

try:
    import triton
    import triton.language as tl
except ImportError:  # pragma: no cover - ambiente CPU sem triton
    triton = None  # type: ignore[assignment]
    tl = None  # type: ignore[assignment]

KERNEL_PARITY_SCHEMA = "arkhe-gpu-kernel-parity/v1"

AUTOTUNE_SEARCH_SPACE: tuple[dict[str, int], ...] = (
    {
        "BLOCK_SIZE_M": 32,
        "BLOCK_SIZE_N": 32,
        "BLOCK_SIZE_K": 32,
        "GROUP_SIZE_M": 8,
        "num_warps": 4,
        "num_stages": 2,
    },
    {
        "BLOCK_SIZE_M": 64,
        "BLOCK_SIZE_N": 64,
        "BLOCK_SIZE_K": 32,
        "GROUP_SIZE_M": 8,
        "num_warps": 4,
        "num_stages": 3,
    },
    {
        "BLOCK_SIZE_M": 64,
        "BLOCK_SIZE_N": 128,
        "BLOCK_SIZE_K": 32,
        "GROUP_SIZE_M": 8,
        "num_warps": 4,
        "num_stages": 4,
    },
    {
        "BLOCK_SIZE_M": 128,
        "BLOCK_SIZE_N": 64,
        "BLOCK_SIZE_K": 32,
        "GROUP_SIZE_M": 8,
        "num_warps": 4,
        "num_stages": 4,
    },
    {
        "BLOCK_SIZE_M": 128,
        "BLOCK_SIZE_N": 128,
        "BLOCK_SIZE_K": 32,
        "GROUP_SIZE_M": 8,
        "num_warps": 8,
        "num_stages": 3,
    },
)


def _build_triton_configs() -> list[Any]:
    if triton is None:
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
        for cfg in AUTOTUNE_SEARCH_SPACE
    ]


if triton is not None and tl is not None:

    @triton.autotune(
        configs=_build_triton_configs(),
        key=["M", "N", "K"],
    )
    @triton.jit
    def tiled_matmul_triton_kernel(
        a_ptr: Any,
        b_ptr: Any,
        c_ptr: Any,
        M: int,
        N: int,
        K: int,
        stride_am: int,
        stride_ak: int,
        stride_bk: int,
        stride_bn: int,
        stride_cm: int,
        stride_cn: int,
        BLOCK_SIZE_M: tl.constexpr,
        BLOCK_SIZE_N: tl.constexpr,
        BLOCK_SIZE_K: tl.constexpr,
        GROUP_SIZE_M: tl.constexpr,
    ) -> None:
        pid = tl.program_id(axis=0)
        num_pid_m = tl.cdiv(M, BLOCK_SIZE_M)
        num_pid_n = tl.cdiv(N, BLOCK_SIZE_N)
        num_pid_in_group = GROUP_SIZE_M * num_pid_n
        group_id = pid // num_pid_in_group
        first_pid_m = group_id * GROUP_SIZE_M
        group_size_m = min(num_pid_m - first_pid_m, GROUP_SIZE_M)
        pid_m = first_pid_m + ((pid % num_pid_in_group) % group_size_m)
        pid_n = (pid % num_pid_in_group) // group_size_m

        offs_am = pid_m * BLOCK_SIZE_M + tl.arange(0, BLOCK_SIZE_M)
        offs_bn = pid_n * BLOCK_SIZE_N + tl.arange(0, BLOCK_SIZE_N)
        offs_k = tl.arange(0, BLOCK_SIZE_K)

        a_ptrs = a_ptr + (offs_am[:, None] * stride_am + offs_k[None, :] * stride_ak)
        b_ptrs = b_ptr + (offs_k[:, None] * stride_bk + offs_bn[None, :] * stride_bn)

        acc = tl.zeros((BLOCK_SIZE_M, BLOCK_SIZE_N), dtype=tl.float32)
        for k_idx in range(0, tl.cdiv(K, BLOCK_SIZE_K)):
            k_remaining = K - k_idx * BLOCK_SIZE_K
            a_mask = (offs_am[:, None] < M) & (offs_k[None, :] < k_remaining)
            b_mask = (offs_k[:, None] < k_remaining) & (offs_bn[None, :] < N)
            a = tl.load(a_ptrs, mask=a_mask, other=0.0)
            b = tl.load(b_ptrs, mask=b_mask, other=0.0)
            acc = tl.dot(a, b, acc)
            a_ptrs += BLOCK_SIZE_K * stride_ak
            b_ptrs += BLOCK_SIZE_K * stride_bk

        offs_cm = pid_m * BLOCK_SIZE_M + tl.arange(0, BLOCK_SIZE_M)
        offs_cn = pid_n * BLOCK_SIZE_N + tl.arange(0, BLOCK_SIZE_N)
        c_ptrs = c_ptr + stride_cm * offs_cm[:, None] + stride_cn * offs_cn[None, :]
        c_mask = (offs_cm[:, None] < M) & (offs_cn[None, :] < N)
        tl.store(c_ptrs, acc, mask=c_mask)

else:  # pragma: no cover - ambiente CPU sem triton
    tiled_matmul_triton_kernel = None


def generate_deterministic_tensors(m: int, n: int, k: int, seed: int = 42) -> tuple[Any, Any]:
    """Gera tensores CUDA float32 com fracoes diadicas identicas ao kernel CUDA e referencia CPU."""
    if torch is None or not torch.cuda.is_available():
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


def triton_matmul(a: Any, b: Any) -> Any:
    """Executa C = A @ B usando o kernel Triton com autotuning e mascaramento de borda."""
    if torch is None or triton is None or tiled_matmul_triton_kernel is None:
        raise RuntimeError("pacotes torch e triton sao obrigatorios para executar triton_matmul")
    if not torch.cuda.is_available():
        raise RuntimeError("GPU CUDA indisponivel para executar triton_matmul")
    if a.ndim != 2 or b.ndim != 2 or a.shape[1] != b.shape[0]:
        raise ValueError(
            f"dimensoes incompativeis para matmul: {tuple(a.shape)} x {tuple(b.shape)}"
        )

    m, k = a.shape
    _, n = b.shape
    c = torch.empty((m, n), device=a.device, dtype=torch.float32)

    def grid(meta: dict[str, int]) -> tuple[int]:
        return (triton.cdiv(m, meta["BLOCK_SIZE_M"]) * triton.cdiv(n, meta["BLOCK_SIZE_N"]),)

    tiled_matmul_triton_kernel[grid](
        a,
        b,
        c,
        m,
        n,
        k,
        a.stride(0),
        a.stride(1),
        b.stride(0),
        b.stride(1),
        c.stride(0),
        c.stride(1),
    )
    return c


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
    if torch is None or triton is None or tiled_matmul_triton_kernel is None:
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

    best_cfg = getattr(tiled_matmul_triton_kernel, "best_config", None)
    if best_cfg is not None:
        kwargs = dict(best_cfg.kwargs)
        tile_m = int(kwargs.get("BLOCK_SIZE_M", 32))
        tile_n = int(kwargs.get("BLOCK_SIZE_N", 32))
        tile_k = int(kwargs.get("BLOCK_SIZE_K", 32))
        num_warps = int(getattr(best_cfg, "num_warps", 4))
        num_stages = int(getattr(best_cfg, "num_stages", 2))
    else:
        tile_m, tile_n, tile_k, num_warps, num_stages = 32, 32, 32, 4, 2

    shared_mem_bytes = (tile_m * tile_k + tile_k * tile_n) * 4 * num_stages
    avg_s = triton_ms * 1e-3
    flops = 2.0 * m * n * k
    bytes_moved = 4.0 * (m * k + k * n + m * n)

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
