"""Testes de regressão de consumidor para as guardas fail-closed em `csrc/cuda_utils.cpp`.

Compila `csrc/cuda_utils.cpp` com um compilador C++20 local contra cabeçalhos stub mínimos
de Torch/pybind11/CUDA para validar em hosts somente CPU (sem GPU nem TileLang) que:
- `alloc_tensor` rejeita `size <= 0` antes de chamar `cuMemAlloc`;
- `export_ipc_tensor` rejeita `ptr == 0` e `nbytes <= 0` antes de chamar `cudaIpcGetMemHandle`;
- `import_ipc_tensor` rejeita payload com tamanho inválido ou `nbytes <= 0` antes de chamar `cudaIpcOpenMemHandle`;
- `checked_round_up_page_size` rejeita `sz == 0` e overflow aritmético em `size_t`.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

_DEEPINFER_ROOT = Path(__file__).resolve().parent.parent
_CSRC_DIR = _DEEPINFER_ROOT / "csrc"

_STUB_TORCH_EXTENSION_H = r"""
#pragma once

#include <cstdint>
#include <cstring>
#include <functional>
#include <initializer_list>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/types.h>
#include <vector>

namespace deepinfer_test_stub {

template <typename... Args>
inline std::string format_check_msg(Args &&...args) {
    std::ostringstream oss;
    (oss << ... << std::forward<Args>(args));
    return oss.str();
}

inline int g_from_blob_calls = 0;
inline void *g_last_blob_ptr = nullptr;
inline int64_t g_last_blob_size = 0;

} // namespace deepinfer_test_stub

#define TORCH_CHECK(cond, ...)                                                                      \
    do {                                                                                            \
        if (!(cond)) {                                                                              \
            throw std::runtime_error(::deepinfer_test_stub::format_check_msg(__VA_ARGS__));         \
        }                                                                                           \
    } while (0)

#define TORCH_CHECK_EQ(a, b)                                                                        \
    TORCH_CHECK((a) == (b), "TORCH_CHECK_EQ failed: ", (a), " != ", (b))

namespace pybind11 {

using ssize_t = ::ssize_t;

class bytes {
public:
    bytes() = default;
    bytes(const char *data, size_t len) : data_(data, len) {}
    const bytes *ptr() const { return this; }
    const char *raw_data() const { return data_.data(); }
    ssize_t raw_size() const { return static_cast<ssize_t>(data_.size()); }
    const std::string &str() const { return data_; }

private:
    std::string data_;
};

struct arg {
    explicit arg(const char *) {}
};

class module {
public:
    template <typename... Args>
    module &def(const char *, Args &&...) {
        return *this;
    }
};

} // namespace pybind11

#define PYBIND11_BYTES_AS_STRING(p) ((p)->raw_data())
#define PYBIND11_BYTES_SIZE(p) ((p)->raw_size())

namespace at {

using IntArrayRef = std::initializer_list<int64_t>;

enum class Device { kCUDA, kPrivateUse1 };
enum class ScalarType { kByte };

struct TensorOptions {
    Device dev = Device::kCUDA;
    ScalarType dt = ScalarType::kByte;
    TensorOptions &device(Device d) {
        dev = d;
        return *this;
    }
    TensorOptions &dtype(ScalarType t) {
        dt = t;
        return *this;
    }
};

struct Tensor {
    void *ptr = nullptr;
    int64_t size = 0;
};

} // namespace at

namespace torch {

using at::Device;
using at::Tensor;
inline constexpr Device kCUDA = Device::kCUDA;
inline constexpr at::ScalarType kByte = at::ScalarType::kByte;

template <typename Deleter>
inline Tensor from_blob(void *ptr, at::IntArrayRef sizes, Deleter, const at::TensorOptions &) {
    ::deepinfer_test_stub::g_from_blob_calls++;
    ::deepinfer_test_stub::g_last_blob_ptr = ptr;
    ::deepinfer_test_stub::g_last_blob_size = (sizes.size() > 0) ? *sizes.begin() : 0;
    return Tensor{ptr, ::deepinfer_test_stub::g_last_blob_size};
}

} // namespace torch
"""

_STUB_CUDA_STREAM_H = r"""
#pragma once

namespace at::cuda {

struct CUDAStream {
    void *stream() const { return nullptr; }
};

inline CUDAStream getCurrentCUDAStream() { return CUDAStream{}; }

} // namespace at::cuda
"""

_STUB_CUDA_H = r"""
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

using cudaError_t = int;
using CUresult = int;
using CUdeviceptr = uintptr_t;
using cudaStream_t = void *;

inline constexpr cudaError_t cudaSuccess = 0;
inline constexpr cudaError_t cudaErrorInvalidValue = 1;
inline constexpr CUresult CUDA_SUCCESS = 0;
inline constexpr CUresult CUDA_ERROR_INVALID_VALUE = 1;
inline constexpr unsigned int cudaIpcMemLazyEnablePeerAccess = 1;
inline constexpr int cudaMemcpyDefault = 4;

struct cudaIpcMemHandle_t {
    char reserved[64];
};

namespace deepinfer_test_stub {

inline int g_cu_mem_alloc_calls = 0;
inline size_t g_last_alloc_bytes = 0;
inline void *g_next_alloc_ptr = reinterpret_cast<void *>(0x100000);

inline int g_ipc_get_calls = 0;
inline void *g_last_ipc_get_ptr = nullptr;

inline int g_ipc_open_calls = 0;
inline void *g_next_ipc_open_ptr = reinterpret_cast<void *>(0x200000);

inline void reset_counters() {
    g_cu_mem_alloc_calls = 0;
    g_last_alloc_bytes = 0;
    g_next_alloc_ptr = reinterpret_cast<void *>(0x100000);
    g_ipc_get_calls = 0;
    g_last_ipc_get_ptr = nullptr;
    g_ipc_open_calls = 0;
    g_next_ipc_open_ptr = reinterpret_cast<void *>(0x200000);
    g_from_blob_calls = 0;
    g_last_blob_ptr = nullptr;
    g_last_blob_size = 0;
}

} // namespace deepinfer_test_stub

inline const char *cudaGetErrorString(cudaError_t err) {
    return (err == cudaSuccess) ? "no error" : "cuda error";
}

inline CUresult cuGetErrorString(CUresult err, const char **pStr) {
    *pStr = (err == CUDA_SUCCESS) ? "no error" : "cu error";
    return CUDA_SUCCESS;
}

inline CUresult cuMemAlloc(CUdeviceptr *dptr, size_t bytesize) {
    ::deepinfer_test_stub::g_cu_mem_alloc_calls++;
    ::deepinfer_test_stub::g_last_alloc_bytes = bytesize;
    *dptr = reinterpret_cast<CUdeviceptr>(::deepinfer_test_stub::g_next_alloc_ptr);
    return CUDA_SUCCESS;
}

inline CUresult cuMemFree(CUdeviceptr) { return CUDA_SUCCESS; }

inline cudaError_t cudaIpcGetMemHandle(cudaIpcMemHandle_t *handle, void *devPtr) {
    ::deepinfer_test_stub::g_ipc_get_calls++;
    ::deepinfer_test_stub::g_last_ipc_get_ptr = devPtr;
    std::memset(handle, 0xAB, sizeof(*handle));
    return cudaSuccess;
}

inline cudaError_t cudaIpcOpenMemHandle(void **devPtr, cudaIpcMemHandle_t, unsigned int) {
    ::deepinfer_test_stub::g_ipc_open_calls++;
    *devPtr = ::deepinfer_test_stub::g_next_ipc_open_ptr;
    return cudaSuccess;
}

inline cudaError_t cudaIpcCloseMemHandle(void *) { return cudaSuccess; }

inline cudaError_t cudaMemcpyAsync(void *, const void *, size_t, int, cudaStream_t) { return cudaSuccess; }
"""

_HARNESS_CPP = r"""
#include <cassert>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>

#include "cuda_utils.hpp"
#include <cuda.h>

using namespace deepinfer::cuda::utils;
using namespace deepinfer_test_stub;

struct MirrorIpcInfo {
    cudaIpcMemHandle_t handle;
    ssize_t nbytes;
};

static void expect_throws_fail_closed(const std::string &label, const std::function<void()> &fn) {
    bool threw = false;
    std::string msg;
    try {
        fn();
    } catch (const std::runtime_error &e) {
        threw = true;
        msg = e.what();
    }
    if (!threw) {
        std::cerr << "EXPECTED EXCEPTION for " << label << " but succeeded\n";
        std::exit(1);
    }
    if (msg.find("FAIL_CLOSED") == std::string::npos) {
        std::cerr << "EXPECTED FAIL_CLOSED in exception for " << label << ", got: " << msg << "\n";
        std::exit(1);
    }
}

static py::bytes make_ipc_payload(ssize_t nbytes) {
    MirrorIpcInfo info = {};
    info.nbytes = nbytes;
    return py::bytes(reinterpret_cast<const char *>(&info), sizeof(info));
}

static int run_non_positive_size_tests() {
    reset_counters();

    // 1. alloc_tensor deve rejeitar size <= 0 sem chamar cuMemAlloc.
    for (ssize_t bad : {ssize_t{0}, ssize_t{-1}, ssize_t{-4096}, std::numeric_limits<ssize_t>::min()}) {
        expect_throws_fail_closed("alloc_tensor(" + std::to_string(bad) + ")", [&] {
            (void)alloc_tensor(bad);
        });
    }
    if (g_cu_mem_alloc_calls != 0) {
        std::cerr << "cuMemAlloc was called " << g_cu_mem_alloc_calls << " times for non-positive sizes\n";
        return 1;
    }

    // 2. export_ipc_tensor deve rejeitar nbytes <= 0 sem chamar cudaIpcGetMemHandle.
    for (ssize_t bad : {ssize_t{0}, ssize_t{-1}, ssize_t{-64}, std::numeric_limits<ssize_t>::min()}) {
        expect_throws_fail_closed("export_ipc_tensor(0x1000, " + std::to_string(bad) + ")", [&] {
            (void)export_ipc_tensor(0x1000, bad);
        });
    }
    if (g_ipc_get_calls != 0) {
        std::cerr << "cudaIpcGetMemHandle was called " << g_ipc_get_calls << " times for non-positive nbytes\n";
        return 1;
    }

    // 3. import_ipc_tensor deve rejeitar info.nbytes <= 0 sem chamar cudaIpcOpenMemHandle.
    for (ssize_t bad : {ssize_t{0}, ssize_t{-1}, ssize_t{-64}, std::numeric_limits<ssize_t>::min()}) {
        py::bytes payload = make_ipc_payload(bad);
        expect_throws_fail_closed("import_ipc_tensor(nbytes=" + std::to_string(bad) + ")", [&] {
            (void)import_ipc_tensor(payload);
        });
    }
    if (g_ipc_open_calls != 0) {
        std::cerr << "cudaIpcOpenMemHandle was called " << g_ipc_open_calls << " times for non-positive nbytes\n";
        return 1;
    }

    // 4. Controle positivo: valores válidos continuam funcionando normalmente.
    auto allocated = alloc_tensor(1);
    if (!allocated.has_value() || g_cu_mem_alloc_calls != 1 || g_last_alloc_bytes != kCudaPageSize || allocated->size != 1) {
        std::cerr << "positive alloc_tensor(1) failed\n";
        return 1;
    }
    py::bytes exported = export_ipc_tensor(0x1000, 64);
    if (g_ipc_get_calls != 1 || exported.raw_size() != static_cast<ssize_t>(sizeof(MirrorIpcInfo))) {
        std::cerr << "positive export_ipc_tensor(0x1000, 64) failed\n";
        return 1;
    }
    auto imported = import_ipc_tensor(exported);
    if (!imported.has_value() || g_ipc_open_calls != 1 || imported->size != 64) {
        std::cerr << "positive import_ipc_tensor failed\n";
        return 1;
    }

    return 0;
}

static int run_null_ptr_tests() {
    reset_counters();
    expect_throws_fail_closed("export_ipc_tensor(0, 64)", [] { (void)export_ipc_tensor(0, 64); });
    expect_throws_fail_closed("export_ipc_tensor(0, 0)", [] { (void)export_ipc_tensor(0, 0); });
    if (g_ipc_get_calls != 0) {
        std::cerr << "cudaIpcGetMemHandle was called for null ptr\n";
        return 1;
    }
    return 0;
}

static int run_round_up_overflow_tests() {
    reset_counters();
    constexpr size_t kMax = std::numeric_limits<size_t>::max();
    constexpr size_t kMaxAligned = kMax - (kCudaPageSize - 1);

    expect_throws_fail_closed("checked_round_up_page_size(0)", [] { (void)checked_round_up_page_size(0); });
    expect_throws_fail_closed("checked_round_up_page_size(SIZE_MAX - 4094)", [] {
        (void)checked_round_up_page_size(kMaxAligned + 1);
    });
    expect_throws_fail_closed("checked_round_up_page_size(SIZE_MAX)", [] {
        (void)checked_round_up_page_size(kMax);
    });

    if (checked_round_up_page_size(1) != kCudaPageSize) {
        return 1;
    }
    if (checked_round_up_page_size(kCudaPageSize) != kCudaPageSize) {
        return 1;
    }
    if (checked_round_up_page_size(kCudaPageSize + 1) != 2 * kCudaPageSize) {
        return 1;
    }
    if (checked_round_up_page_size(kMaxAligned) != kMaxAligned) {
        return 1;
    }
    return 0;
}

static int run_invalid_payload_size_tests() {
    reset_counters();
    expect_throws_fail_closed("import_ipc_tensor(empty)", [] { (void)import_ipc_tensor(py::bytes("", 0)); });
    expect_throws_fail_closed("import_ipc_tensor(short)", [] { (void)import_ipc_tensor(py::bytes("abc", 3)); });
    std::string oversized(sizeof(MirrorIpcInfo) + 8, '\0');
    expect_throws_fail_closed("import_ipc_tensor(oversized)", [&] {
        (void)import_ipc_tensor(py::bytes(oversized.data(), oversized.size()));
    });
    if (g_ipc_open_calls != 0) {
        std::cerr << "cudaIpcOpenMemHandle was called for invalid payload size\n";
        return 1;
    }
    return 0;
}

static int run_null_driver_ptr_tests() {
    reset_counters();
    g_next_alloc_ptr = nullptr;
    auto alloc_res = alloc_tensor(128);
    if (alloc_res.has_value() || g_from_blob_calls != 0) {
        std::cerr << "alloc_tensor must return nullopt when driver yields nullptr\n";
        return 1;
    }

    reset_counters();
    py::bytes valid_payload = make_ipc_payload(128);
    g_next_ipc_open_ptr = nullptr;
    auto ipc_res = import_ipc_tensor(valid_payload);
    if (ipc_res.has_value() || g_from_blob_calls != 0) {
        std::cerr << "import_ipc_tensor must return nullopt when driver yields nullptr\n";
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        std::cerr << "usage: harness <case>\n";
        return 2;
    }
    std::string mode = argv[1];
    if (mode == "non_positive_size") {
        return run_non_positive_size_tests();
    }
    if (mode == "null_ptr") {
        return run_null_ptr_tests();
    }
    if (mode == "round_up_overflow") {
        return run_round_up_overflow_tests();
    }
    if (mode == "invalid_payload_size") {
        return run_invalid_payload_size_tests();
    }
    if (mode == "null_driver_ptr") {
        return run_null_driver_ptr_tests();
    }
    std::cerr << "unknown mode: " << mode << "\n";
    return 2;
}
"""


def _find_cxx_compiler() -> str:
    for candidate in ("g++", "clang++", "c++"):
        resolved = shutil.which(candidate)
        if resolved:
            return resolved
    pytest.fail("FAIL_CLOSED: nenhum compilador C++20 (g++/clang++/c++) encontrado para validar csrc/cuda_utils.cpp")


@pytest.fixture(scope="module")
def cuda_utils_harness(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Compila `csrc/cuda_utils.cpp` real contra stubs mínimos de Torch/CUDA."""
    compiler = _find_cxx_compiler()
    build_dir = tmp_path_factory.mktemp("cuda_utils_bounds")

    stub_inc = build_dir / "stubs"
    (stub_inc / "torch").mkdir(parents=True)
    (stub_inc / "c10" / "cuda").mkdir(parents=True)
    (stub_inc / "torch" / "extension.h").write_text(_STUB_TORCH_EXTENSION_H, encoding="utf-8")
    (stub_inc / "c10" / "cuda" / "CUDAStream.h").write_text(_STUB_CUDA_STREAM_H, encoding="utf-8")
    (stub_inc / "cuda.h").write_text(_STUB_CUDA_H, encoding="utf-8")

    harness_src = build_dir / "harness.cpp"
    harness_src.write_text(_HARNESS_CPP, encoding="utf-8")
    binary = build_dir / "cuda_utils_harness"

    cmd = [
        compiler,
        "-std=c++20",
        "-O2",
        "-Wall",
        "-Wextra",
        "-I",
        str(stub_inc),
        "-I",
        str(_CSRC_DIR),
        str(_CSRC_DIR / "cuda_utils.cpp"),
        str(harness_src),
        "-o",
        str(binary),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"Falha ao compilar csrc/cuda_utils.cpp:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
    return binary


def _run_case(binary: Path, case: str) -> None:
    res = subprocess.run([str(binary), case], capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"Caso '{case}' falhou (rc={res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"


def test_alloc_and_ipc_reject_non_positive_size(cuda_utils_harness: Path) -> None:
    """Teste consumidor fail-closed: alloc_tensor, export_ipc_tensor e import_ipc_tensor rejeitam size/nbytes <= 0."""
    _run_case(cuda_utils_harness, "non_positive_size")


def test_export_ipc_rejects_null_pointer(cuda_utils_harness: Path) -> None:
    """Verifica que export_ipc_tensor rejeita ptr == 0 antes de invocar cudaIpcGetMemHandle."""
    _run_case(cuda_utils_harness, "null_ptr")


def test_round_up_page_size_bounds_and_overflow(cuda_utils_harness: Path) -> None:
    """Verifica alinhamento de página e proteção contra sz == 0 e overflow em size_t."""
    _run_case(cuda_utils_harness, "round_up_overflow")


def test_import_ipc_rejects_invalid_payload_size(cuda_utils_harness: Path) -> None:
    """Verifica que import_ipc_tensor rejeita payloads vazios, truncados ou excedentes."""
    _run_case(cuda_utils_harness, "invalid_payload_size")


def test_alloc_and_import_reject_null_driver_pointer(cuda_utils_harness: Path) -> None:
    """Verifica que ponteiro nulo devolvido pelo driver resulta em std::nullopt sem chamar make_from_blob."""
    _run_case(cuda_utils_harness, "null_driver_ptr")
