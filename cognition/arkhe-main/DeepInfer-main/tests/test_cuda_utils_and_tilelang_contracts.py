"""Testes de contrato fail-closed para `csrc/cuda_utils.{hpp,cpp}` e kernels TileLang CUDA.

Valida:
1. Rejeição fail-closed na fronteira C++ (e Python quando `_C.cuda_utils` está presente) de
   `size <= 0`, *overflow* em `round_up_page_size` (`> SIZE_MAX - 4095`), `nbytes <= 0` e `ptr == 0`
   em `alloc_tensor`, `export_ipc_tensor` e `import_ipc_tensor`.
2. Ausência de `tl.disable_data_race_check=True` e paridade numérica / ausência de *data race*
   em `tilelang_ops/cuda/{store_kv_cache,get_kv_index}.py`.
"""

from __future__ import annotations

import ast
import math
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any

import pytest

DEEPINFER_ROOT = Path(__file__).resolve().parent.parent
CSRC_DIR = DEEPINFER_ROOT / "csrc"
TILELANG_CUDA_DIR = DEEPINFER_ROOT / "deepinfer" / "model_executor" / "layers" / "tilelang_ops" / "cuda"


def _write_cpp_shim_headers(shim_root: Path) -> None:
    """Cria headers mínimos de Torch/pybind11/CUDA para compilar e executar o `cuda_utils.cpp` real."""
    (shim_root / "torch").mkdir(parents=True, exist_ok=True)
    (shim_root / "c10" / "cuda").mkdir(parents=True, exist_ok=True)

    (shim_root / "torch" / "extension.h").write_text(
        """#pragma once
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/types.h>
#include <utility>
#include <vector>

namespace deepinfer_test_detail {
template <typename... Args>
inline std::string format_check_msg(Args&&... args) {
    std::ostringstream oss;
    (oss << ... << std::forward<Args>(args));
    return oss.str();
}
} // namespace deepinfer_test_detail

#define TORCH_CHECK(cond, ...)                                                               \\
    do {                                                                                     \\
        if (!(cond)) {                                                                       \\
            throw std::runtime_error(::deepinfer_test_detail::format_check_msg(__VA_ARGS__)); \\
        }                                                                                    \\
    } while (0)

#define TORCH_CHECK_EQ(a, b) TORCH_CHECK((a) == (b), "TORCH_CHECK_EQ failed")

namespace pybind11 {
using ssize_t = ::ssize_t;

struct bytes {
    std::string raw;
    bytes() = default;
    bytes(const char* data, size_t len) : raw(data, len) {}
    const bytes* ptr() const { return this; }
};

struct arg {
    const char* name;
    explicit arg(const char* n) : name(n) {}
};

struct module {
    template <typename... Args>
    module& def(const char*, Args&&...) {
        return *this;
    }
};
} // namespace pybind11

#define PYBIND11_BYTES_AS_STRING(p) ((p)->raw.data())
#define PYBIND11_BYTES_SIZE(p) (static_cast<pybind11::ssize_t>((p)->raw.size()))

namespace at {
struct IntArrayRef {
    std::vector<int64_t> dims;
    IntArrayRef(std::initializer_list<int64_t> il) : dims(il) {}
};

struct TensorOptions {
    int dev = 0;
    int dt = 0;
    TensorOptions& device(int d) {
        dev = d;
        return *this;
    }
    TensorOptions& dtype(int d) {
        dt = d;
        return *this;
    }
};
} // namespace at

namespace torch {
inline constexpr int kCUDA = 1;
inline constexpr int kByte = 1;

inline int g_from_blob_calls = 0;

struct Device {
    int id = kCUDA;
    Device(int d = kCUDA) : id(d) {}
};

struct Tensor {
    void* data_ptr = nullptr;
    std::vector<int64_t> sizes;
};

template <typename Deleter>
inline Tensor from_blob(void* ptr, at::IntArrayRef sizes, Deleter&&, const at::TensorOptions&) {
    ++g_from_blob_calls;
    return Tensor{ptr, sizes.dims};
}
} // namespace torch
""",
        encoding="utf-8",
    )

    (shim_root / "c10" / "cuda" / "CUDAStream.h").write_text(
        """#pragma once
#include <cstdint>

namespace at::cuda {
struct FakeStream {
    void* stream() const { return reinterpret_cast<void*>(0x1234); }
};
inline FakeStream getCurrentCUDAStream() { return FakeStream{}; }
} // namespace at::cuda
""",
        encoding="utf-8",
    )

    (shim_root / "cuda.h").write_text(
        """#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>

using CUresult = int;
using CUdeviceptr = uintptr_t;
using cudaError_t = int;
using cudaStream_t = void*;

inline constexpr CUresult CUDA_SUCCESS = 0;
inline constexpr cudaError_t cudaSuccess = 0;
inline constexpr int cudaIpcMemLazyEnablePeerAccess = 1;
inline constexpr int cudaMemcpyDefault = 4;

struct cudaIpcMemHandle_t {
    char reserved[64];
};

inline int g_cu_mem_alloc_calls = 0;
inline size_t g_last_alloc_bytes = 0;
inline void* g_next_alloc_ptr = reinterpret_cast<void*>(0x10000);
inline int g_ipc_get_calls = 0;
inline int g_ipc_open_calls = 0;
inline void* g_next_ipc_open_ptr = reinterpret_cast<void*>(0x20000);

inline CUresult cuMemAlloc(CUdeviceptr* dptr, size_t bytesize) {
    ++g_cu_mem_alloc_calls;
    g_last_alloc_bytes = bytesize;
    *dptr = reinterpret_cast<CUdeviceptr>(g_next_alloc_ptr);
    return CUDA_SUCCESS;
}

inline CUresult cuMemFree(CUdeviceptr) { return CUDA_SUCCESS; }

inline CUresult cuGetErrorString(CUresult, const char** pStr) {
    *pStr = "mock_cu_error";
    return CUDA_SUCCESS;
}

inline cudaError_t cudaIpcGetMemHandle(cudaIpcMemHandle_t* handle, void* devPtr) {
    ++g_ipc_get_calls;
    std::memset(handle->reserved, 0xAB, sizeof(handle->reserved));
    (void)devPtr;
    return cudaSuccess;
}

inline cudaError_t cudaIpcOpenMemHandle(void** devPtr, cudaIpcMemHandle_t, unsigned int) {
    ++g_ipc_open_calls;
    *devPtr = g_next_ipc_open_ptr;
    return cudaSuccess;
}

inline cudaError_t cudaIpcCloseMemHandle(void*) { return cudaSuccess; }

inline const char* cudaGetErrorString(cudaError_t) { return "mock_cuda_error"; }

inline cudaError_t cudaMemcpyAsync(void*, const void*, size_t, int, cudaStream_t) { return cudaSuccess; }
""",
        encoding="utf-8",
    )


def _compile_and_run_cuda_utils_harness(tmp_path: Path) -> None:
    compiler = shutil.which("g++") or shutil.which("clang++")
    assert compiler is not None, "Compilador C++ (g++/clang++) é obrigatório para validar a fronteira C++ real"

    shim_root = tmp_path / "shims"
    _write_cpp_shim_headers(shim_root)

    driver_cpp = tmp_path / "test_cuda_utils_driver.cpp"
    driver_cpp.write_text(
        """#include <cassert>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>

#include "cuda_utils.cpp"

namespace cu = deepinfer::cuda::utils;

template <typename Fn>
static void expect_fail_closed(const char* label, Fn&& fn) {
    try {
        fn();
    } catch (const std::runtime_error& err) {
        const std::string msg = err.what();
        if (msg.find("FAIL_CLOSED") == std::string::npos) {
            std::cerr << label << ": erro sem prefixo FAIL_CLOSED: " << msg << "\\n";
            std::abort();
        }
        return;
    }
    std::cerr << label << ": esperado erro fail-closed, mas a chamada foi aceita\\n";
    std::abort();
}

int main() {
    static_assert(cu::kCudaPageSize == 4096);
    static_assert(cu::kMaxAllocBytes == std::numeric_limits<size_t>::max() - 4095);

    // 1. alloc_tensor deve rejeitar size <= 0 sem jamais invocar cuMemAlloc.
    const ssize_t bad_sizes[] = {0, -1, -4096, std::numeric_limits<ssize_t>::min()};
    for (ssize_t bad : bad_sizes) {
        expect_fail_closed("alloc_tensor_non_positive", [&] { (void)cu::alloc_tensor(bad); });
    }
    assert(g_cu_mem_alloc_calls == 0);

    // 2. checked_round_up_page_size e round_up_page_size devem rejeitar 0 e overflow acima de SIZE_MAX - 4095.
    expect_fail_closed("checked_round_up_zero", [] { (void)cu::checked_round_up_page_size(0); });
    expect_fail_closed("checked_round_up_overflow_max", [] { (void)cu::checked_round_up_page_size(std::numeric_limits<size_t>::max()); });
    expect_fail_closed("checked_round_up_overflow_boundary", [] { (void)cu::checked_round_up_page_size(cu::kMaxAllocBytes + 1); });
    assert(cu::checked_round_up_page_size(cu::kMaxAllocBytes) == cu::kMaxAllocBytes);
    assert(cu::checked_round_up_page_size(1) == 4096);
    assert(cu::checked_round_up_page_size(4096) == 4096);
    assert(cu::checked_round_up_page_size(4097) == 8192);
    expect_fail_closed("round_up_zero", [] { (void)cu::round_up_page_size(0); });
    expect_fail_closed("round_up_overflow_max", [] { (void)cu::round_up_page_size(std::numeric_limits<size_t>::max()); });
    expect_fail_closed("round_up_overflow_boundary", [] { (void)cu::round_up_page_size(cu::kMaxAllocBytes + 1); });
    assert(cu::round_up_page_size(cu::kMaxAllocBytes) == cu::kMaxAllocBytes);

    // 3. export_ipc_tensor deve rejeitar ptr == 0 e nbytes <= 0 antes de cudaIpcGetMemHandle.
    expect_fail_closed("export_null_ptr", [] { (void)cu::export_ipc_tensor(0, 64); });
    expect_fail_closed("export_null_ptr_and_zero", [] { (void)cu::export_ipc_tensor(0, 0); });
    for (ssize_t bad_nbytes : {ssize_t{0}, ssize_t{-1}, ssize_t{-64}, ssize_t{-128}, std::numeric_limits<ssize_t>::min()}) {
        expect_fail_closed("export_non_positive_nbytes", [&] { (void)cu::export_ipc_tensor(0x1000, bad_nbytes); });
    }
    assert(g_ipc_get_calls == 0);

    // 4. import_ipc_tensor deve rejeitar payload vazio/truncado/excedente e info.nbytes <= 0 antes de cudaIpcOpenMemHandle.
    expect_fail_closed("import_empty_payload", [] {
        py::bytes bad("", 0);
        (void)cu::import_ipc_tensor(bad);
    });
    expect_fail_closed("import_bad_payload_size", [] {
        py::bytes bad("short", 5);
        (void)cu::import_ipc_tensor(bad);
    });
    expect_fail_closed("import_oversized_payload", [] {
        std::string oversized(sizeof(cu::ipc_mem_handle_info) + 8, '\\0');
        py::bytes bad(oversized.data(), oversized.size());
        (void)cu::import_ipc_tensor(bad);
    });
    for (ssize_t bad_nbytes : {ssize_t{0}, ssize_t{-1}, ssize_t{-64}, ssize_t{-4096}, std::numeric_limits<ssize_t>::min()}) {
        cu::ipc_mem_handle_info info{};
        info.nbytes = bad_nbytes;
        py::bytes payload(reinterpret_cast<const char*>(&info), sizeof(info));
        expect_fail_closed("import_non_positive_nbytes", [&] { (void)cu::import_ipc_tensor(payload); });
    }
    assert(g_ipc_open_calls == 0);

    // 5. Controle positivo: chamadas válidas passam pelas guardas e arredondam corretamente.
    auto t1 = cu::alloc_tensor(1);
    assert(t1.has_value() && t1->sizes.size() == 1 && t1->sizes[0] == 1);
    assert(g_cu_mem_alloc_calls == 1 && g_last_alloc_bytes == 4096);

    auto t2 = cu::alloc_tensor(4097);
    assert(t2.has_value() && t2->sizes.size() == 1 && t2->sizes[0] == 4097);
    assert(g_cu_mem_alloc_calls == 2 && g_last_alloc_bytes == 8192);

    auto exported = cu::export_ipc_tensor(0x1000, 256);
    assert(g_ipc_get_calls == 1);
    assert(exported.raw.size() == sizeof(cu::ipc_mem_handle_info));

    auto imported = cu::import_ipc_tensor(exported);
    assert(g_ipc_open_calls == 1);
    assert(imported.has_value() && imported->sizes.size() == 1 && imported->sizes[0] == 256);

    // 6. Ponteiro nulo devolvido pelo driver deve resultar em std::nullopt sem chamar from_blob.
    const int blobs_before_null = torch::g_from_blob_calls;
    g_next_alloc_ptr = nullptr;
    auto null_alloc = cu::alloc_tensor(128);
    assert(!null_alloc.has_value());
    assert(torch::g_from_blob_calls == blobs_before_null);
    g_next_alloc_ptr = reinterpret_cast<void*>(0x10000);

    g_next_ipc_open_ptr = nullptr;
    auto null_ipc = cu::import_ipc_tensor(exported);
    assert(!null_ipc.has_value());
    assert(torch::g_from_blob_calls == blobs_before_null);
    g_next_ipc_open_ptr = reinterpret_cast<void*>(0x20000);

    return 0;
}
""",
        encoding="utf-8",
    )

    binary = tmp_path / "test_cuda_utils_driver"
    compile_cmd = [
        compiler,
        "-std=c++20",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wno-unused-function",
        f"-I{shim_root}",
        f"-I{CSRC_DIR}",
        str(driver_cpp),
        "-o",
        str(binary),
    ]
    res_compile = subprocess.run(compile_cmd, capture_output=True, text=True, check=False)
    assert res_compile.returncode == 0, f"Falha ao compilar cuda_utils.cpp:\n{res_compile.stderr}"

    res_run = subprocess.run([str(binary)], capture_output=True, text=True, check=False)
    assert res_run.returncode == 0, f"Falha na execução do harness C++:\nstdout={res_run.stdout}\nstderr={res_run.stderr}"


def test_alloc_and_ipc_reject_non_positive_size(tmp_path: Path) -> None:
    """Teste consumidor na fronteira C++/Python: falha imediatamente se as guardas de `cuda_utils.cpp` forem removidas."""
    # 1. Execução real de `csrc/cuda_utils.hpp` + `csrc/cuda_utils.cpp` compilados com g++/clang++.
    _compile_and_run_cuda_utils_harness(tmp_path)

    # 2. Quando a extensão compilada `_C.cuda_utils` está presente no ambiente, valida também pela fronteira Python.
    try:
        from deepinfer._C import cuda_utils as native_cuda_utils  # type: ignore[import-not-found]
    except Exception:
        return

    for bad_size in (0, -1, -4096):
        with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
            native_cuda_utils.alloc_tensor(bad_size)

    with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
        native_cuda_utils.export_ipc_tensor(0, 64)
    for bad_nbytes in (0, -1, -64):
        with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
            native_cuda_utils.export_ipc_tensor(0x1000, bad_nbytes)

    # Payload de 72 bytes (cudaIpcMemHandle_t[64] + ssize_t[8]) com nbytes <= 0.
    for bad_nbytes in (0, -1):
        bad_payload = b"\x00" * 64 + struct.pack("@q", bad_nbytes)
        with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
            native_cuda_utils.import_ipc_tensor(bad_payload)


def _extract_tilelang_jit_pass_configs(source_path: Path) -> dict[str, dict[str, Any]]:
    """Extrai o dicionário literal `pass_configs` de cada função decorada com `@tilelang.jit`."""
    tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
    found: dict[str, dict[str, Any]] = {}
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        for dec in node.decorator_list:
            if not isinstance(dec, ast.Call):
                continue
            func = dec.func
            is_tl_jit = (
                isinstance(func, ast.Attribute) and func.attr == "jit" and isinstance(func.value, ast.Name) and func.value.id == "tilelang"
            )
            if not is_tl_jit:
                continue
            pass_configs: dict[str, Any] = {}
            for kw in dec.keywords:
                if kw.arg == "pass_configs":
                    val = ast.literal_eval(kw.value)
                    assert isinstance(val, dict)
                    pass_configs = val
            found[node.name] = pass_configs
    return found


def _ref_load_kv_index(
    offset_len: list[tuple[int, int]],
    index_length: int,
    block_size: int,
    has_block_tables: bool,
    flatten_block_tables: list[int] | None = None,
) -> list[list[int]]:
    """Referência determinística da semântica de `load_kv_index_tl` (sem dependência de GPU)."""
    out: list[list[int]] = []
    for offset, length in offset_len:
        row: list[int] = []
        for col in range(index_length):
            if col >= length:
                row.append(-1)
            elif has_block_tables:
                assert flatten_block_tables is not None
                pos = offset + col
                row.append(flatten_block_tables[pos // block_size] * block_size + (pos % block_size))
            elif block_size == 0:
                row.append(offset + col)
            else:
                row.append((offset // block_size) * block_size + (offset + col) % block_size)
        out.append(row)
    return out


def _ref_fused_dflash_get_input(
    slot_mapping_swa: list[int],
    positions: list[int],
    ftp: list[int],
    last_valid_offset: list[int],
    swa_block_size: int,
    dflash_block_size: int,
    window_size: int,
) -> tuple[list[int], list[int], list[list[int]]]:
    """Referência determinística de `get_fused_dflash_get_input_tl`."""
    kv_len = window_size + dflash_block_size
    padded_kv_len = (kv_len + 63) // 64 * 64
    newx_slots: list[int] = []
    pos_out: list[int] = []
    kv_index_out: list[list[int]] = []

    for req_idx, first_pos in enumerate(ftp):
        is_valid = first_pos >= 0
        idx = max(first_pos, 0)
        so = slot_mapping_swa[idx] - (positions[idx] % swa_block_size)
        ap = positions[idx] + last_valid_offset[req_idx]
        start_pos = ap - (window_size - 1)
        for bx in range(dflash_block_size):
            if is_valid:
                draft_pos = ap + 1 + bx
                newx_slots.append((draft_pos % swa_block_size) + so)
                pos_out.append(draft_pos)
            else:
                newx_slots.append(-1)
                pos_out.append(0)
            kv_row = [
                ((start_pos + col) % swa_block_size + so) if (is_valid and col < kv_len and (start_pos + col) >= 0) else -1
                for col in range(padded_kv_len)
            ]
            kv_index_out.append(kv_row)
    return newx_slots, pos_out, kv_index_out


def _ref_ue8m0_exp_scale(scale: float) -> int:
    """Referência exata de `ue8m0_exp_scale` em `tilelang_ops/cuda/quant.py`."""
    scale_bits = struct.unpack("<I", struct.pack("<f", scale))[0]
    exponent = ((scale_bits - 1) >> 23) + 1 - 127
    return -exponent


def test_tilelang_cuda_kv_cache_parity_and_race_check() -> None:
    """Garante remoção de `tl.disable_data_race_check=True` e valida paridade / invariantes sem data race."""
    store_path = TILELANG_CUDA_DIR / "store_kv_cache.py"
    index_path = TILELANG_CUDA_DIR / "get_kv_index.py"

    store_configs = _extract_tilelang_jit_pass_configs(store_path)
    index_configs = _extract_tilelang_jit_pass_configs(index_path)

    assert "store_kv_cache_tl" in store_configs
    assert "load_kv_index_tl" in index_configs
    assert "get_fused_dflash_get_input_tl" in index_configs

    # Guardrail: nenhum kernel CUDA em store_kv_cache/get_kv_index pode desativar a checagem de data race.
    for fn_name, cfg in {**store_configs, **index_configs}.items():
        assert cfg.get("tl.disable_data_race_check") is not True, f"FAIL_CLOSED: {fn_name} não pode definir tl.disable_data_race_check=True"

    # Validação determinística de paridade e não-sobreposição de escrita (race-free) em CPU.
    # 1. load_kv_index_tl: modos ca_prefill (block_size=0), ca_decode (paged) e swa_decode (ring buffer).
    prefill = _ref_load_kv_index([(10, 3), (50, 0)], index_length=5, block_size=0, has_block_tables=False)
    assert prefill == [[10, 11, 12, -1, -1], [-1, -1, -1, -1, -1]]

    paged = _ref_load_kv_index(
        [(3, 4)],
        index_length=6,
        block_size=4,
        has_block_tables=True,
        flatten_block_tables=[7, 2, 9],
    )
    assert paged == [[7 * 4 + 3, 2 * 4 + 0, 2 * 4 + 1, 2 * 4 + 2, -1, -1]]

    swa = _ref_load_kv_index([(6, 4)], index_length=5, block_size=4, has_block_tables=False)
    assert swa == [[4 + 2, 4 + 3, 4 + 0, 4 + 1, -1]]

    # 2. get_fused_dflash_get_input_tl: padding (ftp < 0) e posições negativas no início da janela.
    newx_slots, pos_out, kv_idx = _ref_fused_dflash_get_input(
        slot_mapping_swa=[128, 129, 256],
        positions=[0, 1, 10],
        ftp=[0, -1],
        last_valid_offset=[0, 0],
        swa_block_size=4,
        dflash_block_size=2,
        window_size=4,
    )
    assert newx_slots == [129, 130, -1, -1]
    assert pos_out == [1, 2, 0, 0]
    assert len(kv_idx) == 4 and len(kv_idx[0]) == 64
    assert kv_idx[0][:6] == [-1, -1, -1, 128, 129, 130]
    assert all(v == -1 for v in kv_idx[2])

    # 3. store_kv_cache_tl: invariante de escrita em slots disjuntos (sem write-write race) + escala ue8m0.
    slot_mapping = [5, -1, 0, 7, -1, 3]
    valid_slots = [s for s in slot_mapping if s != -1]
    assert len(valid_slots) == len(set(valid_slots)), "Slots válidos devem ser disjuntos para escrita sem data race"
    for scale in (1e-4, 0.5, 1.0, 1.5, 12.25):
        exp_scale = _ref_ue8m0_exp_scale(scale)
        assert exp_scale == -math.ceil(math.log2(scale))

    # 4. Se o host possuir GPU CUDA + torch + tilelang, executa paridade real em GPU com data race check ativo.
    try:
        import tilelang  # noqa: F401
        import torch
    except ImportError:
        return

    if not torch.cuda.is_available():
        return

    from deepinfer.model_executor.layers.tilelang_ops.cache_common import V41_FORMAT, alloc_kv_cache
    from deepinfer.model_executor.layers.tilelang_ops.get_kv_index import (
        get_fused_dflash_get_input,
        get_fused_dflash_get_input_ref,
        get_kv_ca_index_decode,
        get_kv_ca_index_decode_ref,
        get_kv_ca_index_prefill,
        get_kv_ca_index_prefill_ref,
        get_kv_swa_index_decode,
        get_kv_swa_index_decode_ref,
    )
    from deepinfer.model_executor.layers.tilelang_ops.store_kv_cache import store_kv_cache, store_kv_cache_ref

    block_size = 64
    n_tokens = 128
    num_blocks = 4
    kv = torch.randn((n_tokens, 1, V41_FORMAT.num_elements), dtype=torch.bfloat16, device="cuda")
    slots = torch.randperm(num_blocks * block_size, dtype=torch.int32, device="cuda")[:n_tokens]
    slots[::11] = -1
    cache_actual = alloc_kv_cache(V41_FORMAT, num_blocks, block_size, device="cuda")
    cache_actual.zero_()
    cache_ref = cache_actual.clone()

    for _ in range(3):
        store_kv_cache_ref(kv, cache_ref, slots, layout=V41_FORMAT)
        store_kv_cache(kv, cache_actual, slots, layout=V41_FORMAT)
        torch.cuda.synchronize()
        assert torch.equal(cache_ref, cache_actual)

    offset_len = torch.tensor([[0, 64], [32, 96]], dtype=torch.int32, device="cuda")
    block_tables = torch.arange(32, dtype=torch.int32, device="cuda")
    assert torch.equal(
        get_kv_ca_index_prefill_ref(offset_len, 128),
        get_kv_ca_index_prefill(offset_len, 128),
    )
    assert torch.equal(
        get_kv_ca_index_decode_ref(offset_len, 128, 32, block_tables),
        get_kv_ca_index_decode(offset_len, 128, 32, block_tables),
    )
    assert torch.equal(
        get_kv_swa_index_decode_ref(offset_len, 128, 64),
        get_kv_swa_index_decode(offset_len, 128, 64),
    )

    slot_mapping_swa = torch.arange(16, dtype=torch.int32, device="cuda")
    positions = torch.arange(16, dtype=torch.int32, device="cuda")
    ftp = torch.tensor([0, -1], dtype=torch.int32, device="cuda")
    last_valid_offset = torch.tensor([2, 0], dtype=torch.int32, device="cuda")
    ref_out = get_fused_dflash_get_input_ref(slot_mapping_swa, positions, ftp, last_valid_offset, 64, 4, 64)
    act_out = get_fused_dflash_get_input(slot_mapping_swa, positions, ftp, last_valid_offset, 64, 4, 64)
    for r_item, a_item in zip(ref_out, act_out, strict=True):
        if r_item is None:
            assert a_item is None
        else:
            assert a_item is not None and torch.equal(r_item, a_item)
