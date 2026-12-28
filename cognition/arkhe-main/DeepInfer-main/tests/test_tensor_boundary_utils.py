"""Testes de consumidor/integração fail-closed para os contratos de fronteira de tensores do DeepInfer.

Compila os headers e fontes C++20 reais (`csrc/tensor_boundary_utils.hpp`, `csrc/engine/outputs.hpp`,
`csrc/engine/scheduler.hpp`, `csrc/engine/mtp_varlen.hpp`, `csrc/utils/object_pool.hpp`,
`csrc/asc_utils.cpp`) contra stubs mínimos de Torch/pybind11/ACL para validar em hosts somente CPU que:
- `RequestOutputPool::release` e `validate_live_ptr_any_pool` rejeitam ponteiro nulo, fora do pool,
  desalinhado, double-free (em chamadas consecutivas ou duplicado no mesmo lote) e arrays NumPy
  não-contíguos ou 2D;
- `~BasicRequestOutputPool()` destrói objetos ainda vivos ao sair de escopo (contador de destrutor);
- `ObjectPoolPyObject::release` rejeita double-free e objetos pooled estrangeiros sem UB;
- `build_request_outputs` rejeita tensores não-contíguos (strided/transposed), `dtype` incompatível,
  tensores CUDA onde CPU é exigido, tamanhos insuficientes e `pushed_tokens_before_finish_py`
  fatiado/não-contíguo ou 2D, retornando arrays NumPy donos da própria memória;
- `Scheduler::process_outputs` rejeita `accepted_token_ids`/`output_token_ids` não-contíguos, CUDA,
  `dtype` incompatível e `num_output_tokens > scheduled_seqs.size()`;
- `Scheduler::fork_seq` exige `py::array_t<int32_t, c_style | forcecast>` 1D, rejeita arrays 2D ou
  buffers inválidos/nulos e copia com segurança arrays strided 1D após materialização C-contiguous;
- `clone_and_zero_states_and_blocks` rejeita `states`/`blocks` não-contíguos e `src`/`dst` fora de
  `[0, size(0))` antes de invocar `cuda_copy_async` e preserva integridade do primeiro retorno NumPy
  após chamadas consecutivas (sem `static std::vector` com capsule vazio);
- `MTPVarlen::update_runtime` rejeita curva vazia, `graph_size > max_curve` e `graph_size <= 0`;
- `asc_utils.cpp::checked_round_up_page_size` e `alloc_tensor` rejeitam `0`, `SIZE_MAX - 1`,
  `SIZE_MAX` e `kMaxAllocBytes + 1` sem wrap-around nem chamada a `aclrtMalloc`;
- `graph_timer_cuda.cpp` (`OwnedEventHandle`, `BorrowedEventView`, `checked_handle`,
  `EventRecordNodeHandle` e `GraphHandle`) garante RAII move-only com `cudaEventDestroy` exato para
  `OwnedEventHandle`, `== 0` para `BorrowedEventView`, tolerância a `cudaErrorCudartUnloading` no
  destrutor, rejeição fail-closed em handle `0`/movido antes de qualquer `reinterpret_cast`/chamada
  CUDA, holder `std::unique_ptr` em `pybind.cpp` e retenção de `graph_owner_` em
  `EventRecordNodeHandle`;
- `Lockable` (`csrc/utils/lockable.hpp`) e `BlockManagerMutexAcquire` (`csrc/engine/block_manager.hpp`)
  garantem rollback de `state_manager` quando o segundo lock (`block_manager->lock()`) lança exceção,
  destrutor `~BlockManagerMutexAcquire() noexcept` via `unlock_nothrow()` sem `std::terminate` mesmo
  sob erro de `pthread_mutex_unlock`, e ausência de `abort()` em `clock_gettime`.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

_DEEPINFER_ROOT = Path(__file__).resolve().parent.parent
_CSRC_DIR = _DEEPINFER_ROOT / "csrc"

_ASC_TORCH_EXTENSION_H = r"""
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

namespace deepinfer_asc_stub {

template <typename... Args>
inline std::string format_check_msg(Args &&...args) {
    std::ostringstream oss;
    (oss << ... << std::forward<Args>(args));
    return oss.str();
}

inline int g_acl_malloc_calls = 0;
inline size_t g_last_acl_malloc_bytes = 0;
inline void *g_next_acl_ptr = reinterpret_cast<void *>(0x400000);
inline int g_from_blob_calls = 0;

inline void reset() {
    g_acl_malloc_calls = 0;
    g_last_acl_malloc_bytes = 0;
    g_next_acl_ptr = reinterpret_cast<void *>(0x400000);
    g_from_blob_calls = 0;
}

} // namespace deepinfer_asc_stub

#define TORCH_CHECK(cond, ...)                                                                  \
    do {                                                                                        \
        if (!(cond)) {                                                                          \
            throw std::runtime_error(::deepinfer_asc_stub::format_check_msg(__VA_ARGS__));      \
        }                                                                                       \
    } while (0)

#define TORCH_CHECK_EQ(a, b) TORCH_CHECK((a) == (b), "TORCH_CHECK_EQ failed")
#define TORCH_CHECK_GT(a, b) TORCH_CHECK((a) > (b), "TORCH_CHECK_GT failed")

namespace pybind11 {

using ssize_t = ::ssize_t;

class bytes {
public:
    bytes() = default;
    bytes(const char *data, size_t len) : data_(data, len) {}
    const bytes *ptr() const { return this; }
    const char *raw_data() const { return data_.data(); }
    ssize_t raw_size() const { return static_cast<ssize_t>(data_.size()); }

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

namespace c10 {
enum class DeviceType { CPU, CUDA, PrivateUse1 };
} // namespace c10

namespace at {

using IntArrayRef = std::initializer_list<int64_t>;
enum class ScalarType { kByte };

struct Device {
    c10::DeviceType type = c10::DeviceType::PrivateUse1;
    Device(c10::DeviceType t = c10::DeviceType::PrivateUse1) : type(t) {}
};

struct TensorOptions {
    Device dev;
    ScalarType dt = ScalarType::kByte;
    TensorOptions &device(c10::DeviceType d) {
        dev = Device(d);
        return *this;
    }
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
inline constexpr c10::DeviceType kCUDA = c10::DeviceType::CUDA;
inline constexpr c10::DeviceType kPrivateUse1 = c10::DeviceType::PrivateUse1;
inline constexpr at::ScalarType kByte = at::ScalarType::kByte;

template <typename Deleter>
inline Tensor from_blob(void *ptr, at::IntArrayRef sizes, Deleter, const at::TensorOptions &) {
    ::deepinfer_asc_stub::g_from_blob_calls++;
    return Tensor{ptr, sizes.size() > 0 ? *sizes.begin() : 0};
}

} // namespace torch

namespace at_npu::native {
template <typename Deleter>
inline torch::Tensor from_blob(void *ptr, at::IntArrayRef sizes, Deleter, const at::TensorOptions &) {
    ::deepinfer_asc_stub::g_from_blob_calls++;
    return torch::Tensor{ptr, sizes.size() > 0 ? *sizes.begin() : 0};
}
} // namespace at_npu::native
"""

_ASC_ACL_H = r"""
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>

using aclError = int;
using aclrtStream = void *;

inline constexpr aclError ACL_SUCCESS = 0;
inline constexpr int ACL_RT_IPC_MEM_IMPORT_FLAG_ENABLE_PEER_ACCESS = 1;
inline constexpr int ACL_RT_IPC_MEM_EXPORT_FLAG_DISABLE_PID_VALIDATION = 1;
inline constexpr int ACL_MEM_MALLOC_HUGE_FIRST = 0;
inline constexpr int ACL_MEMCPY_DEVICE_TO_DEVICE = 3;

inline aclError aclrtIpcMemClose(const char *) { return ACL_SUCCESS; }
inline aclError aclrtIpcMemImportByKey(void **ptr, const char *, int) {
    *ptr = reinterpret_cast<void *>(0x400000);
    return ACL_SUCCESS;
}
inline aclError aclrtIpcMemGetExportKey(void *, size_t, char *key, size_t key_len, int) {
    std::memset(key, 'K', key_len);
    return ACL_SUCCESS;
}
inline aclError aclrtFree(void *) { return ACL_SUCCESS; }
inline aclError aclrtMalloc(void **ptr, size_t size, int) {
    ::deepinfer_asc_stub::g_acl_malloc_calls++;
    ::deepinfer_asc_stub::g_last_acl_malloc_bytes = size;
    *ptr = ::deepinfer_asc_stub::g_next_acl_ptr;
    return ACL_SUCCESS;
}
inline aclError aclrtMemcpyAsync(void *, size_t, const void *, size_t, int, aclrtStream) { return ACL_SUCCESS; }
"""

_ASC_NPU_ALLOC_H = r"""
#pragma once
#include <cstddef>
namespace c10_npu {
inline constexpr size_t kAclIpcHandleSize = 65;
} // namespace c10_npu
"""

_ASC_NPU_STREAM_H = r"""
#pragma once
namespace c10_npu {
struct NPUStream {
    void *stream() const { return nullptr; }
};
inline NPUStream getCurrentNPUStream() { return NPUStream{}; }
} // namespace c10_npu
"""

_ASC_HARNESS_CPP = r"""
#include <cstdint>
#include <functional>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>

#include "cuda_utils.hpp"
#include "tensor_boundary_utils.hpp"

using namespace deepinfer::cuda::utils;
using namespace deepinfer_asc_stub;

static void expect_fail_closed(const std::string &label, const std::function<void()> &fn) {
    bool threw = false;
    std::string msg;
    try {
        fn();
    } catch (const std::runtime_error &e) {
        threw = true;
        msg = e.what();
    }
    if (!threw) {
        std::cerr << "EXPECTED FAIL_CLOSED exception for " << label << " but succeeded\n";
        std::exit(1);
    }
    if (msg.find("FAIL_CLOSED") == std::string::npos) {
        std::cerr << "EXPECTED FAIL_CLOSED prefix for " << label << ", got: " << msg << "\n";
        std::exit(1);
    }
}

int main() {
    reset();
    constexpr size_t kSizeMax = std::numeric_limits<size_t>::max();

    // 1. Rejeita 0, SIZE_MAX - 1, SIZE_MAX e kMaxAllocBytes + 1 sem wrap-around.
    expect_fail_closed("checked_round_up_page_size(0)", [] { (void)checked_round_up_page_size(0); });
    expect_fail_closed("checked_round_up_page_size(SIZE_MAX - 1)", [] {
        (void)checked_round_up_page_size(kSizeMax - 1);
    });
    expect_fail_closed("checked_round_up_page_size(SIZE_MAX)", [] {
        (void)checked_round_up_page_size(kSizeMax);
    });
    expect_fail_closed("checked_round_up_page_size(kMaxAllocBytes + 1)", [] {
        (void)checked_round_up_page_size(kMaxAllocBytes + 1);
    });
    expect_fail_closed("checked_round_up_page_size(custom max_bytes)", [] {
        (void)deepinfer::checked_round_up_page_size(8193, 4096, 8192);
    });
    expect_fail_closed("checked_round_up_page_size(page_size=0)", [] {
        (void)deepinfer::checked_round_up_page_size(64, 0, kMaxAllocBytes);
    });

    // 2. alloc_tensor rejeita size <= 0 sem chamar aclrtMalloc.
    for (ssize_t bad : {ssize_t{0}, ssize_t{-1}, ssize_t{-4096}, std::numeric_limits<ssize_t>::min()}) {
        expect_fail_closed("alloc_tensor(" + std::to_string(bad) + ")", [&] { (void)alloc_tensor(bad); });
    }
    if (g_acl_malloc_calls != 0) {
        std::cerr << "aclrtMalloc called " << g_acl_malloc_calls << " times on invalid inputs\n";
        return 1;
    }

    // 3. Controles positivos.
    if (checked_round_up_page_size(1) != 4096 || checked_round_up_page_size(4096) != 4096 ||
        checked_round_up_page_size(4097) != 8192 || checked_round_up_page_size(kMaxAllocBytes) != kMaxAllocBytes) {
        std::cerr << "positive checked_round_up_page_size checks failed\n";
        return 1;
    }
    auto t = alloc_tensor(128);
    if (!t.has_value() || g_acl_malloc_calls != 1 || g_last_acl_malloc_bytes != 4096 || t->size != 128) {
        std::cerr << "positive alloc_tensor(128) failed\n";
        return 1;
    }
    return 0;
}
"""

_ENGINE_TORCH_EXTENSION_H = r"""
#pragma once

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <functional>
#include <initializer_list>
#include <memory>
#include <optional>
#include <ostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/types.h>
#include <tuple>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace deepinfer_engine_stub {

template <typename... Args>
inline std::string format_check_msg(Args &&...args) {
    std::ostringstream oss;
    (oss << ... << std::forward<Args>(args));
    return oss.str();
}

struct CopyCall {
    void *dst = nullptr;
    void *src = nullptr;
    size_t size = 0;
    uint64_t stream = 0;
};

inline std::vector<CopyCall> g_copy_calls;

inline void reset_copy_calls() { g_copy_calls.clear(); }

} // namespace deepinfer_engine_stub

#define TORCH_CHECK(cond, ...)                                                                      \
    do {                                                                                            \
        if (!(cond)) {                                                                              \
            throw std::runtime_error(::deepinfer_engine_stub::format_check_msg(__VA_ARGS__));       \
        }                                                                                           \
    } while (0)

#define TORCH_CHECK_EQ(a, b) TORCH_CHECK((a) == (b), "TORCH_CHECK_EQ failed: ", (a), " != ", (b))
#define TORCH_CHECK_NE(a, b) TORCH_CHECK((a) != (b), "TORCH_CHECK_NE failed")
#define TORCH_CHECK_GT(a, b) TORCH_CHECK((a) > (b), "TORCH_CHECK_GT failed")
#define TORCH_CHECK_GE(a, b) TORCH_CHECK((a) >= (b), "TORCH_CHECK_GE failed")
#define TORCH_CHECK_LT(a, b) TORCH_CHECK((a) < (b), "TORCH_CHECK_LT failed")
#define TORCH_CHECK_LE(a, b) TORCH_CHECK((a) <= (b), "TORCH_CHECK_LE failed")

inline int PyGILState_Check() { return 0; }

namespace c10 {

template <typename T>
using optional = std::optional<T>;
inline constexpr std::nullopt_t nullopt = std::nullopt;

enum class DeviceType { CPU, CUDA, PrivateUse1 };

struct Device {
    DeviceType type = DeviceType::CPU;
    Device(DeviceType t = DeviceType::CPU) : type(t) {}
    bool is_cpu() const { return type == DeviceType::CPU; }
    bool is_cuda() const { return type == DeviceType::CUDA; }
};

inline std::ostream &operator<<(std::ostream &os, const Device &d) {
    return os << (d.type == DeviceType::CPU ? "cpu" : (d.type == DeviceType::CUDA ? "cuda" : "privateuse1"));
}

enum class ScalarType { Bool, Byte, Int, Long, Float, Double, UInt64 };

inline std::ostream &operator<<(std::ostream &os, ScalarType st) {
    switch (st) {
        case ScalarType::Bool: return os << "bool";
        case ScalarType::Byte: return os << "uint8";
        case ScalarType::Int: return os << "int32";
        case ScalarType::Long: return os << "int64";
        case ScalarType::Float: return os << "float32";
        case ScalarType::Double: return os << "float64";
        case ScalarType::UInt64: return os << "uint64";
    }
    return os << "unknown";
}

template <typename T>
struct CppTypeToScalarType;
template <> struct CppTypeToScalarType<bool> { static constexpr ScalarType value = ScalarType::Bool; };
template <> struct CppTypeToScalarType<uint8_t> { static constexpr ScalarType value = ScalarType::Byte; };
template <> struct CppTypeToScalarType<int32_t> { static constexpr ScalarType value = ScalarType::Int; };
template <> struct CppTypeToScalarType<int64_t> { static constexpr ScalarType value = ScalarType::Long; };
template <> struct CppTypeToScalarType<float> { static constexpr ScalarType value = ScalarType::Float; };
template <> struct CppTypeToScalarType<double> { static constexpr ScalarType value = ScalarType::Double; };
template <> struct CppTypeToScalarType<uint64_t> { static constexpr ScalarType value = ScalarType::UInt64; };

} // namespace c10

namespace at {

using c10::Device;
using c10::DeviceType;
using c10::ScalarType;

using IntArrayRef = std::vector<int64_t>;

inline std::ostream &operator<<(std::ostream &os, const IntArrayRef &v) {
    os << "[";
    for (size_t i = 0; i < v.size(); ++i) {
        if (i) os << ", ";
        os << v[i];
    }
    return os << "]";
}

struct TensorOptions {
    Device dev = Device(DeviceType::CPU);
    ScalarType dt = ScalarType::Int;
    TensorOptions() = default;
    explicit TensorOptions(ScalarType t) : dt(t) {}
    TensorOptions &device(Device d) { dev = d; return *this; }
    TensorOptions &device(DeviceType d) { dev = Device(d); return *this; }
    TensorOptions &dtype(ScalarType t) { dt = t; return *this; }
    TensorOptions &pinned_memory(bool) { return *this; }
};

template <typename T, size_t N>
struct TensorAccessor {
    T *ptr_ = nullptr;
    const int64_t *sizes_ = nullptr;
    const int64_t *strides_ = nullptr;
    TensorAccessor(T *p, const int64_t *s, const int64_t *st) : ptr_(p), sizes_(s), strides_(st) {}
    T &operator[](int64_t i) const { return ptr_[i]; }
};

template <typename T>
struct TensorAccessor<T, 2> {
    T *ptr_ = nullptr;
    const int64_t *sizes_ = nullptr;
    const int64_t *strides_ = nullptr;
    TensorAccessor(T *p, const int64_t *s, const int64_t *st) : ptr_(p), sizes_(s), strides_(st) {}
    T *operator[](int64_t i) const { return ptr_ + i * (strides_ ? strides_[0] : 1); }
};

inline size_t scalar_itemsize(ScalarType st) {
    switch (st) {
        case ScalarType::Bool: return sizeof(bool);
        case ScalarType::Byte: return sizeof(uint8_t);
        case ScalarType::Int: return sizeof(int32_t);
        case ScalarType::Long: return sizeof(int64_t);
        case ScalarType::Float: return sizeof(float);
        case ScalarType::Double: return sizeof(double);
        case ScalarType::UInt64: return sizeof(uint64_t);
    }
    return 1;
}

class Tensor {
public:
    Tensor() = default;

    static Tensor make(std::vector<int64_t> sizes, ScalarType dtype, Device dev = Device(DeviceType::CPU), bool contiguous = true) {
        Tensor t;
        t.defined_ = true;
        t.sizes_ = std::move(sizes);
        t.dtype_ = dtype;
        t.device_ = dev;
        t.contiguous_ = contiguous;
        int64_t n = 1;
        for (int64_t s : t.sizes_) n *= s;
        t.numel_ = t.sizes_.empty() ? 0 : n;
        t.storage_ = std::make_shared<std::vector<uint8_t>>(static_cast<size_t>(std::max<int64_t>(t.numel_, 1)) * scalar_itemsize(dtype), 0);
        return t;
    }

    bool defined() const { return defined_; }
    Device device() const { return device_; }
    bool is_contiguous() const { return contiguous_; }
    ScalarType scalar_type() const { return dtype_; }
    int64_t dim() const { return static_cast<int64_t>(sizes_.size()); }
    const std::vector<int64_t> &sizes() const { return sizes_; }
    int64_t size(int64_t d) const { return sizes_.at(static_cast<size_t>(d)); }
    int64_t numel() const { return numel_; }
    size_t nbytes() const { return static_cast<size_t>(numel_) * scalar_itemsize(dtype_); }

    void *data_ptr() const { return storage_ ? storage_->data() : nullptr; }
    template <typename T>
    T *data_ptr() const {
        return reinterpret_cast<T *>(data_ptr());
    }
    template <typename T>
    T *mutable_data_ptr() {
        return reinterpret_cast<T *>(data_ptr());
    }
    template <typename T, size_t N>
    TensorAccessor<T, N> accessor() const {
        return TensorAccessor<T, N>(data_ptr<T>(), sizes_.data(), nullptr);
    }
    template <typename T>
    T item() const {
        return *data_ptr<T>();
    }
    Tensor operator[](int64_t idx) const {
        Tensor sub;
        sub.defined_ = defined_;
        sub.dtype_ = dtype_;
        sub.device_ = device_;
        sub.contiguous_ = contiguous_;
        if (sizes_.size() > 1) {
            sub.sizes_.assign(sizes_.begin() + 1, sizes_.end());
        } else {
            sub.sizes_ = {1};
        }
        int64_t n = 1;
        for (int64_t s : sub.sizes_) n *= s;
        sub.numel_ = n;
        sub.storage_ = storage_;
        sub.byte_offset_ = byte_offset_ + static_cast<size_t>(idx) * static_cast<size_t>(n) * scalar_itemsize(dtype_);
        return sub;
    }
    Tensor &zero_() {
        if (storage_ && byte_offset_ + nbytes() <= storage_->size()) {
            std::memset(storage_->data() + byte_offset_, 0, nbytes());
        }
        return *this;
    }

private:
    bool defined_ = false;
    std::vector<int64_t> sizes_;
    ScalarType dtype_ = ScalarType::Int;
    Device device_ = Device(DeviceType::CPU);
    bool contiguous_ = true;
    int64_t numel_ = 0;
    std::shared_ptr<std::vector<uint8_t>> storage_;
    size_t byte_offset_ = 0;
};

} // namespace at

namespace torch {

using at::Device;
using at::IntArrayRef;
using at::ScalarType;
using at::Tensor;
using at::TensorOptions;

inline constexpr c10::DeviceType kCPU = c10::DeviceType::CPU;
inline constexpr c10::DeviceType kCUDA = c10::DeviceType::CUDA;
inline constexpr c10::DeviceType kPrivateUse1 = c10::DeviceType::PrivateUse1;
inline constexpr ScalarType kBool = ScalarType::Bool;
inline constexpr ScalarType kByte = ScalarType::Byte;
inline constexpr ScalarType kInt32 = ScalarType::Int;
inline constexpr ScalarType kInt64 = ScalarType::Long;
inline constexpr ScalarType kFloat32 = ScalarType::Float;

template <typename T>
inline Tensor tensor(T v, const TensorOptions &opts) {
    Tensor t = Tensor::make({1}, opts.dt, opts.dev, true);
    *t.mutable_data_ptr<T>() = v;
    return t;
}

template <typename Deleter>
inline Tensor from_blob(void *, at::IntArrayRef, Deleter, const TensorOptions &) {
    return Tensor{};
}

} // namespace torch

namespace c10d {

enum class ReduceOp { MIN, MAX, SUM };

struct AllreduceOptions {
    ReduceOp reduceOp = ReduceOp::MIN;
};

struct Work {
    void wait() {}
};

struct ProcessGroup {
    std::string getBackendName() const { return "gloo"; }
    int getSize() const { return 1; }
    int getRank() const { return 0; }
    std::shared_ptr<Work> allreduce(std::vector<at::Tensor> &, const AllreduceOptions &) { return std::make_shared<Work>(); }
};

} // namespace c10d

namespace pybind11 {

using ssize_t = ::ssize_t;

struct gil_scoped_release {};
struct gil_scoped_acquire {};

struct capsule {
    std::shared_ptr<void> owner_;
    capsule() = default;
    template <typename F>
    explicit capsule(F &&) {}
    capsule(void *ptr, void (*deleter)(void *)) : owner_(ptr, deleter) {}
};

enum class return_value_policy { reference };

struct buffer_info {
    void *ptr = nullptr;
    ssize_t itemsize = 0;
    ssize_t size = 0;
    ssize_t ndim = 0;
    std::vector<ssize_t> shape;
    std::vector<ssize_t> strides;

    buffer_info() = default;
    template <typename T>
    buffer_info(T *p, size_t n, bool = false)
        : ptr(const_cast<std::remove_const_t<T> *>(p)),
          itemsize(sizeof(T)),
          size(static_cast<ssize_t>(n)),
          ndim(1),
          shape{static_cast<ssize_t>(n)},
          strides{static_cast<ssize_t>(sizeof(T))} {}
};

struct array {
    static constexpr int c_style = 1;
    static constexpr int forcecast = 2;

    array() = default;
    array(const buffer_info &, const capsule &) {}
};

struct bytes {
    std::string raw;
    bytes() = default;
    bytes(const char *d, size_t n) : raw(d, n) {}
    const bytes *ptr() const { return this; }
};

struct object {
    bool none_ = true;
    std::shared_ptr<void> payload_;
    void *raw_ptr_ = nullptr;
    std::unordered_map<std::string, int> int_attrs_;
    std::unordered_map<std::string, bool> bool_attrs_;
    std::unordered_map<std::string, float> float_attrs_;
    std::unordered_map<std::string, std::string> str_attrs_;
    buffer_info buf_info_{};
    bool has_buffer_ = false;
    bool convertible_to_int32_array_ = false;
    std::vector<int32_t> strided_logical_data_;

    object() = default;
    explicit object(bool is_none) : none_(is_none) {}

    bool is_none() const { return none_; }

    object attr(const char *name) const {
        object res(false);
        std::string k(name);
        if (auto it = int_attrs_.find(k); it != int_attrs_.end()) res.int_attrs_["__val__"] = it->second;
        if (auto it = bool_attrs_.find(k); it != bool_attrs_.end()) res.bool_attrs_["__val__"] = it->second;
        if (auto it = float_attrs_.find(k); it != float_attrs_.end()) res.float_attrs_["__val__"] = it->second;
        if (auto it = str_attrs_.find(k); it != str_attrs_.end()) res.str_attrs_["__val__"] = it->second;
        return res;
    }

    object operator()() const { return object(true); }

    template <typename T>
    T cast() const {
        if constexpr (std::is_same_v<T, object>) {
            return *this;
        } else if constexpr (std::is_pointer_v<T>) {
            return static_cast<T>(raw_ptr_);
        } else if constexpr (std::is_same_v<T, bool>) {
            auto it = bool_attrs_.find("__val__");
            return it != bool_attrs_.end() ? it->second : false;
        } else if constexpr (std::is_same_v<T, int>) {
            auto it = int_attrs_.find("__val__");
            return it != int_attrs_.end() ? it->second : 0;
        } else if constexpr (std::is_same_v<T, int64_t>) {
            auto it = int_attrs_.find("__val__");
            return it != int_attrs_.end() ? static_cast<int64_t>(it->second) : int64_t{0};
        } else if constexpr (std::is_same_v<T, float>) {
            auto it = float_attrs_.find("__val__");
            return it != float_attrs_.end() ? it->second : 0.0f;
        } else if constexpr (std::is_same_v<T, double>) {
            auto it = float_attrs_.find("__val__");
            return it != float_attrs_.end() ? static_cast<double>(it->second) : 0.0;
        } else if constexpr (std::is_same_v<T, std::string>) {
            auto it = str_attrs_.find("__val__");
            return it != str_attrs_.end() ? it->second : std::string{};
        } else {
            return T{};
        }
    }
};

inline object none() { return object(true); }

struct dict : object {
    bool empty() const { return true; }
    bool contains(const char *) const { return false; }
    object operator[](const char *) const { return object(true); }
};

struct list : object {
    std::vector<object> items;
    list() : object(false) {}
    explicit list(size_t n) : object(false), items(n) {}
    object &operator[](size_t i) { return items[i]; }
    const object &operator[](size_t i) const { return items[i]; }
    size_t size() const { return items.size(); }
};

struct tuple : object {
    std::vector<std::shared_ptr<void>> items;
    tuple() : object(false) {}
    template <typename T>
    const T &get(size_t i) const {
        return *static_cast<const T *>(items.at(i).get());
    }
};

template <typename... Args>
inline tuple make_tuple(Args &&...args) {
    tuple t;
    (t.items.push_back(std::make_shared<std::decay_t<Args>>(std::forward<Args>(args))), ...);
    return t;
}

struct iterable : object {
    std::vector<object> items;
    auto begin() { return items.begin(); }
    auto end() { return items.end(); }
};

template <typename T>
inline object cast(T *ptr, return_value_policy) {
    object obj(false);
    obj.raw_ptr_ = ptr;
    return obj;
}

template <typename T, int ExtraFlags = 0>
class array_t : public object {
    template <typename, int>
    friend class array_t;

    static std::vector<ssize_t> default_c_strides(const std::vector<ssize_t> &shape) {
        std::vector<ssize_t> strides(shape.size(), static_cast<ssize_t>(sizeof(T)));
        ssize_t acc = static_cast<ssize_t>(sizeof(T));
        for (size_t i = shape.size(); i-- > 0;) {
            strides[i] = acc;
            acc *= std::max<ssize_t>(shape[i], 1);
        }
        return strides;
    }

public:
    array_t() : object(false) {}
    array_t(size_t n, const T *src)
        : object(false),
          data_(src, src + n),
          shape_{static_cast<ssize_t>(n)},
          strides_{static_cast<ssize_t>(sizeof(T))},
          valid_(true) {}
    explicit array_t(std::vector<T> data, std::vector<ssize_t> shape)
        : object(false),
          data_(std::move(data)),
          shape_(std::move(shape)),
          strides_(default_c_strides(shape_)),
          valid_(true) {}
    array_t(std::initializer_list<ssize_t> shape, std::initializer_list<ssize_t> strides, const T *ptr, capsule base)
        : object(false),
          shape_(shape),
          strides_(strides),
          valid_(true),
          uses_external_(true),
          external_ptr_(ptr),
          base_(std::move(base)) {}

    template <int OtherFlags, std::enable_if_t<OtherFlags != ExtraFlags, int> = 0>
    array_t(const array_t<T, OtherFlags> &other)
        : object(other),
          data_(other.data_),
          shape_(other.shape_),
          strides_(other.strides_),
          valid_(other.valid_),
          has_custom_info_(other.has_custom_info_),
          custom_info_(other.custom_info_),
          uses_external_(other.uses_external_),
          external_ptr_(other.external_ptr_),
          base_(other.base_) {}

    static array_t make_strided(std::vector<T> backing, std::vector<ssize_t> shape, std::vector<ssize_t> strides) {
        array_t out;
        out.data_ = std::move(backing);
        out.shape_ = std::move(shape);
        out.strides_ = std::move(strides);
        out.valid_ = true;
        return out;
    }

    static array_t ensure(const object &obj) {
        array_t out;
        if (obj.is_none() || !obj.convertible_to_int32_array_) {
            out.valid_ = false;
            return out;
        }
        out.valid_ = true;
        out.custom_info_ = obj.buf_info_;
        out.has_custom_info_ = obj.has_buffer_;
        if (!obj.strided_logical_data_.empty()) {
            // Simulate c_style | forcecast materializing a contiguous copy from strided input.
            if constexpr (std::is_same_v<T, int32_t>) {
                out.data_ = obj.strided_logical_data_;
            }
            out.shape_ = {static_cast<ssize_t>(out.data_.size())};
            out.strides_ = {static_cast<ssize_t>(sizeof(T))};
            out.has_custom_info_ = false;
        } else {
            out.shape_ = obj.buf_info_.shape;
            out.strides_ = obj.buf_info_.strides.empty() ? default_c_strides(out.shape_) : obj.buf_info_.strides;
        }
        return out;
    }

    explicit operator bool() const { return valid_; }

    const T *data() const { return uses_external_ ? external_ptr_ : data_.data(); }
    T *mutable_data() { return uses_external_ ? const_cast<T *>(external_ptr_) : data_.data(); }
    ssize_t size() const {
        if (has_custom_info_ || uses_external_ || !strides_.empty()) {
            if (shape_.empty()) return 0;
            ssize_t total = 1;
            for (ssize_t d : shape_) total *= d;
            return total;
        }
        return static_cast<ssize_t>(data_.size());
    }
    ssize_t ndim() const { return static_cast<ssize_t>(shape_.size()); }
    const ssize_t *shape() const { return shape_.data(); }

    buffer_info request() const {
        if (has_custom_info_) {
            return custom_info_;
        }
        buffer_info info;
        const ssize_t n = size();
        info.ptr = n > 0 ? const_cast<T *>(data()) : nullptr;
        info.itemsize = static_cast<ssize_t>(sizeof(T));
        info.size = n;
        info.ndim = static_cast<ssize_t>(shape_.size());
        info.shape = shape_;
        info.strides = strides_.empty() ? default_c_strides(shape_) : strides_;
        return info;
    }

    template <ssize_t Dims>
    struct Unchecked {
        const T *ptr;
        std::vector<ssize_t> shape_;
        ssize_t shape(ssize_t d) const { return shape_.at(static_cast<size_t>(d)); }
        const T *data(ssize_t i = 0) const { return ptr + i; }
        T operator()(ssize_t i) const { return ptr[i]; }
        T operator()(ssize_t i, ssize_t j) const { return ptr[i * shape_[1] + j]; }
    };

    template <ssize_t Dims>
    Unchecked<Dims> unchecked() const {
        return Unchecked<Dims>{data(), shape_};
    }

private:
    std::vector<T> data_;
    std::vector<ssize_t> shape_{0};
    std::vector<ssize_t> strides_{static_cast<ssize_t>(sizeof(T))};
    bool valid_ = true;
    bool has_custom_info_ = false;
    buffer_info custom_info_{};
    bool uses_external_ = false;
    const T *external_ptr_ = nullptr;
    capsule base_{};
};

class module {
public:
    template <typename... Args>
    module &def(const char *, Args &&...) {
        return *this;
    }
};

struct arg {
    explicit arg(const char *) {}
};

} // namespace pybind11

namespace deepinfer::cuda::utils {
inline uint64_t get_current_stream() { return 0xCAFE; }
inline void cuda_copy_async(void *dst, void *src, size_t size, uint64_t stream) {
    ::deepinfer_engine_stub::g_copy_calls.push_back({dst, src, size, stream});
}
} // namespace deepinfer::cuda::utils
"""

_ENGINE_HARNESS_CPP = r"""
#include <cstdint>
#include <functional>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "engine/outputs.hpp"
#include "engine/scheduler.hpp"
#include "engine/mtp_varlen.hpp"
#include "tensor_boundary_utils.hpp"
#include "utils/object_pool.hpp"

using namespace deepinfer_engine_stub;

static void expect_fail_closed(const std::string &label, const std::function<void()> &fn) {
    bool threw = false;
    std::string msg;
    try {
        fn();
    } catch (const std::runtime_error &e) {
        threw = true;
        msg = e.what();
    }
    if (!threw) {
        std::cerr << "EXPECTED FAIL_CLOSED exception for " << label << " but succeeded\n";
        std::exit(1);
    }
    if (msg.find("FAIL_CLOSED") == std::string::npos) {
        std::cerr << "EXPECTED FAIL_CLOSED in exception for " << label << ", got: " << msg << "\n";
        std::exit(1);
    }
}

static SequencePtr make_test_sequence(int64_t seq_id = 1) {
    SequenceInit init;
    init.request.request_id = "req-1";
    init.request.seq_id = seq_id;
    init.request.arrival_time = 1.0;
    init.input.tokens = SequenceData(std::vector<int>{10, 20, 30});
    init.input.compressed_tokens = SequenceData(std::vector<int>{1, 2, 3});
    init.cache.block_size = 16;
    init.cache.block_table = {1, 2};
    init.schedule.schedulable = true;
    init.generation.params = py::object(false);
    init.generation.params.int_attrs_["max_tokens"] = 16;
    init.generation.params.int_attrs_["top_logprobs"] = 0;
    init.generation.params.bool_attrs_["ignore_eos"] = false;
    init.generation.params.bool_attrs_["prompt_logprobs"] = false;
    auto seq = std::make_shared<Sequence>(std::move(init));
    seq->schedule.status = SequenceStatus::RUNNING;
    seq->cache.num_tokens = 2;
    return seq;
}

static py::object make_scheduler_config() {
    py::object cfg(false);
    cfg.int_attrs_["max_model_len"] = 128;
    cfg.int_attrs_["max_num_batched_tokens"] = 64;
    cfg.int_attrs_["max_num_seqs"] = 8;
    cfg.int_attrs_["max_num_prompts"] = 4;
    cfg.int_attrs_["prompt_limit"] = 128;
    cfg.bool_attrs_["stop_preempted_request"] = false;
    cfg.bool_attrs_["chunked_prefill"] = false;
    cfg.bool_attrs_["use_cpu_dp_group"] = true;
    cfg.int_attrs_["dp_size"] = 1;
    cfg.int_attrs_["dp_rank"] = 0;
    cfg.int_attrs_["engine_type"] = 0;
    cfg.int_attrs_["prefill_attempt_interval"] = 1;
    cfg.int_attrs_["prefill_any_attempt_interval"] = 1;
    return cfg;
}

static int test_build_request_outputs_boundaries() {
    auto seq = make_test_sequence();
    std::vector<int> empty_vec;
    SchedulerOutputs sched_out({seq}, /*prompt_run=*/false, /*num_batched_tokens=*/1, {}, {}, {1}, 0, empty_vec, empty_vec, empty_vec);
    RequestOutputPool pool;
    py::array_t<int> pushed(std::vector<int>{1}, {1});
    c10::optional<std::vector<c10::optional<PromptLogprobs>>> prompt_lp = c10::nullopt;

    auto valid_ids = torch::Tensor::make({1}, torch::kInt32, torch::Device(torch::kCPU), true);
    valid_ids.mutable_data_ptr<int32_t>()[0] = 42;
    auto valid_lps = torch::Tensor::make({1}, torch::kFloat32, torch::Device(torch::kCPU), true);
    valid_lps.mutable_data_ptr<float>()[0] = -0.5f;

    // 1. Non-contiguous token_ids -> FAIL_CLOSED.
    auto non_contig_ids = torch::Tensor::make({1}, torch::kInt32, torch::Device(torch::kCPU), false);
    expect_fail_closed("build_request_outputs non-contiguous token_ids", [&] {
        (void)build_request_outputs(sched_out, 64, non_contig_ids, valid_lps, c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt,
            c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt, pushed, prompt_lp, &pool);
    });

    // 2. CUDA token_ids where CPU is required -> FAIL_CLOSED.
    auto cuda_ids = torch::Tensor::make({1}, torch::kInt32, torch::Device(torch::kCUDA), true);
    expect_fail_closed("build_request_outputs CUDA token_ids", [&] {
        (void)build_request_outputs(sched_out, 64, cuda_ids, valid_lps, c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt,
            c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt, pushed, prompt_lp, &pool);
    });

    // 3. Incompatible dtype (int64 instead of int32) -> FAIL_CLOSED.
    auto wrong_dtype_ids = torch::Tensor::make({1}, torch::kInt64, torch::Device(torch::kCPU), true);
    expect_fail_closed("build_request_outputs wrong dtype token_ids", [&] {
        (void)build_request_outputs(sched_out, 64, wrong_dtype_ids, valid_lps, c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt,
            c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt, pushed, prompt_lp, &pool);
    });

    // 4. Non-contiguous first_token_positions -> FAIL_CLOSED.
    auto acc_ids = torch::Tensor::make({2}, torch::kInt32, torch::Device(torch::kCPU), true);
    auto acc_lps = torch::Tensor::make({2}, torch::kFloat32, torch::Device(torch::kCPU), true);
    auto non_contig_ftp = torch::Tensor::make({1}, torch::kInt32, torch::Device(torch::kCPU), false);
    expect_fail_closed("build_request_outputs non-contiguous first_token_positions", [&] {
        (void)build_request_outputs(sched_out, 64, valid_ids, valid_lps, c10::nullopt, c10::nullopt, c10::nullopt, acc_ids, acc_lps,
            c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt, pushed, prompt_lp, &pool, non_contig_ftp);
    });

    // 5. CUDA first_token_positions -> FAIL_CLOSED.
    auto cuda_ftp = torch::Tensor::make({1}, torch::kInt32, torch::Device(torch::kCUDA), true);
    expect_fail_closed("build_request_outputs CUDA first_token_positions", [&] {
        (void)build_request_outputs(sched_out, 64, valid_ids, valid_lps, c10::nullopt, c10::nullopt, c10::nullopt, acc_ids, acc_lps,
            c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt, pushed, prompt_lp, &pool, cuda_ftp);
    });

    // 5b. Sliced/non-contiguous pushed_tokens_before_finish_py -> FAIL_CLOSED.
    auto strided_pushed = py::array_t<int, py::array::c_style>::make_strided(
        std::vector<int>{1, 99}, {1}, {static_cast<py::ssize_t>(2 * sizeof(int))});
    expect_fail_closed("build_request_outputs non-contiguous pushed_tokens_before_finish_py", [&] {
        (void)build_request_outputs(sched_out, 64, valid_ids, valid_lps, c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt,
            c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt, strided_pushed, prompt_lp, &pool);
    });

    // 5c. 2D pushed_tokens_before_finish_py -> FAIL_CLOSED.
    py::array_t<int, py::array::c_style> pushed_2d(std::vector<int>{1}, {1, 1});
    expect_fail_closed("build_request_outputs 2D pushed_tokens_before_finish_py", [&] {
        (void)build_request_outputs(sched_out, 64, valid_ids, valid_lps, c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt,
            c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt, pushed_2d, prompt_lp, &pool);
    });

    // 5d. Null request_output_pool -> FAIL_CLOSED.
    expect_fail_closed("build_request_outputs null request_output_pool", [&] {
        (void)build_request_outputs(sched_out, 64, valid_ids, valid_lps, c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt,
            c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt, pushed, prompt_lp, nullptr);
    });

    // 6. Positive control: valid contiguous CPU tensors succeed and consecutive calls do not alias.
    auto out_ptrs = build_request_outputs(sched_out, 64, valid_ids, valid_lps, c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt,
        c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt, pushed, prompt_lp, &pool);
    if (out_ptrs.size() != 1) {
        std::cerr << "positive build_request_outputs returned unexpected count: " << out_ptrs.size() << "\n";
        return 1;
    }
    const uint64_t first_ptr = out_ptrs.data()[0];
    auto *ro = RequestOutputPool::validate_live_ptr_any_pool(first_ptr);
    if (ro->token_id != 42) {
        std::cerr << "positive build_request_outputs token_id mismatch: " << ro->token_id << "\n";
        return 1;
    }
    valid_ids.mutable_data_ptr<int32_t>()[0] = 99;
    auto out_ptrs_2 = build_request_outputs(sched_out, 64, valid_ids, valid_lps, c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt,
        c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt, pushed, prompt_lp, &pool);
    if (out_ptrs.data()[0] != first_ptr || out_ptrs_2.data()[0] == first_ptr) {
        std::cerr << "build_request_outputs aliased returned buffers across consecutive calls!\n";
        return 1;
    }
    pool.release(out_ptrs);
    pool.release(out_ptrs_2);
    return 0;
}

static int test_scheduler_process_outputs_and_fork_seq_boundaries() {
    auto bm = std::make_shared<BlockManager>(16);
    auto pg = std::make_shared<c10d::ProcessGroup>();
    std::vector<int> engram_tbl;
    Scheduler sched(16, bm, nullptr, /*eos=*/2, pg, make_scheduler_config(), /*truncate_len=*/0, /*lookahead=*/0,
        /*prefill_max_sum_seqlen_k=*/128, nullptr, engram_tbl, /*cp_size=*/1, /*vocab_size=*/100, /*log_stats=*/false);

    auto seq = make_test_sequence();
    seq->cache.num_tokens = 2; // len=3, seqlens_q=1 -> advance_optimistically reaches 3 == len
    std::vector<int> empty_vec;
    SchedulerOutputs sched_out({seq}, /*prompt_run=*/false, /*num_batched_tokens=*/1, {}, {}, {1}, 0, empty_vec, empty_vec, empty_vec);

    auto valid_out = torch::Tensor::make({1}, torch::kInt32, torch::Device(torch::kCPU), true);
    valid_out.mutable_data_ptr<int32_t>()[0] = 55;
    auto empty_acc = torch::Tensor::make({0}, torch::kInt32, torch::Device(torch::kCPU), true);
    py::object no_so = py::none();

    // 1. Non-contiguous accepted_token_ids -> FAIL_CLOSED.
    auto non_contig_acc = torch::Tensor::make({1}, torch::kInt32, torch::Device(torch::kCPU), false);
    expect_fail_closed("process_outputs non-contiguous accepted_token_ids", [&] {
        (void)sched.process_outputs(sched_out, non_contig_acc, valid_out, no_so);
    });

    // 2. CUDA output_token_ids -> FAIL_CLOSED.
    auto cuda_out = torch::Tensor::make({1}, torch::kInt32, torch::Device(torch::kCUDA), true);
    expect_fail_closed("process_outputs CUDA output_token_ids", [&] {
        (void)sched.process_outputs(sched_out, empty_acc, cuda_out, no_so);
    });

    // 3. Incompatible dtype for accepted_token_ids -> FAIL_CLOSED.
    auto wrong_dtype_acc = torch::Tensor::make({1}, torch::kInt64, torch::Device(torch::kCPU), true);
    expect_fail_closed("process_outputs wrong dtype accepted_token_ids", [&] {
        (void)sched.process_outputs(sched_out, wrong_dtype_acc, valid_out, no_so);
    });

    // 4. num_output_tokens > scheduled_seqs.size() -> FAIL_CLOSED.
    auto oversized_out = torch::Tensor::make({2}, torch::kInt32, torch::Device(torch::kCPU), true);
    expect_fail_closed("process_outputs num_output_tokens > scheduled_seqs.size()", [&] {
        (void)sched.process_outputs(sched_out, empty_acc, oversized_out, no_so);
    });

    // 5. Positive control: process_outputs succeeds.
    (void)sched.process_outputs(sched_out, empty_acc, valid_out, no_so);
    if (seq->get_last_token_id() != 55) {
        std::cerr << "positive process_outputs failed to append token 55\n";
        return 1;
    }

    // 6. fork_seq: reject 2D blocks array -> FAIL_CLOSED.
    py::object sampling_params(false);
    sampling_params.bool_attrs_["prompt_logprobs"] = false;
    sampling_params.int_attrs_["max_tokens"] = 16;
    sampling_params.int_attrs_["top_logprobs"] = 0;
    sampling_params.bool_attrs_["ignore_eos"] = false;

    int32_t raw_2d[4] = {1, 2, 3, 4};
    py::object blocks_2d(false);
    blocks_2d.convertible_to_int32_array_ = true;
    blocks_2d.has_buffer_ = true;
    blocks_2d.buf_info_.ptr = raw_2d;
    blocks_2d.buf_info_.itemsize = sizeof(int32_t);
    blocks_2d.buf_info_.size = 4;
    blocks_2d.buf_info_.ndim = 2;
    blocks_2d.buf_info_.shape = {2, 2};
    expect_fail_closed("fork_seq 2D blocks", [&] {
        (void)sched.fork_seq(seq, blocks_2d, "b1", sampling_params, py::none(), 0, -1, 2, 2.0);
    });

    // 7. fork_seq: reject non-convertible blocks -> FAIL_CLOSED.
    py::object bad_blocks(false);
    bad_blocks.convertible_to_int32_array_ = false;
    expect_fail_closed("fork_seq non-convertible blocks", [&] {
        (void)sched.fork_seq(seq, bad_blocks, "b2", sampling_params, py::none(), 0, -1, 3, 2.0);
    });

    // 8. fork_seq: reject null buffer ptr with size > 0 -> FAIL_CLOSED.
    py::object null_ptr_blocks(false);
    null_ptr_blocks.convertible_to_int32_array_ = true;
    null_ptr_blocks.has_buffer_ = true;
    null_ptr_blocks.buf_info_.ptr = nullptr;
    null_ptr_blocks.buf_info_.itemsize = sizeof(int32_t);
    null_ptr_blocks.buf_info_.size = 2;
    null_ptr_blocks.buf_info_.ndim = 1;
    null_ptr_blocks.buf_info_.shape = {2};
    expect_fail_closed("fork_seq null ptr blocks", [&] {
        (void)sched.fork_seq(seq, null_ptr_blocks, "b3", sampling_params, py::none(), 0, -1, 4, 2.0);
    });

    // 9. Positive control: strided 1D blocks materialized via c_style | forcecast copies cleanly.
    auto allocated_blocks = bm->allocate_nolock(2);
    py::object strided_1d_blocks(false);
    strided_1d_blocks.convertible_to_int32_array_ = true;
    strided_1d_blocks.strided_logical_data_ = {allocated_blocks[0], allocated_blocks[1]};
    auto forked = sched.fork_seq(seq, strided_1d_blocks, "b4", sampling_params, py::none(), 0, -1, 5, 2.0);
    if (forked->cache.block_table.size() != 2 || forked->cache.block_table[0] != allocated_blocks[0] ||
        forked->cache.block_table[1] != allocated_blocks[1]) {
        std::cerr << "positive fork_seq block_table mismatch\n";
        return 1;
    }
    return 0;
}

static int test_clone_and_zero_states_and_blocks_boundaries() {
    reset_copy_calls();
    auto states_ok = torch::Tensor::make({4, 8}, torch::kFloat32, torch::Device(torch::kCUDA), true);
    auto blocks_ok = torch::Tensor::make({4, 16}, torch::kFloat32, torch::Device(torch::kCUDA), true);
    auto states_non_contig = torch::Tensor::make({4, 8}, torch::kFloat32, torch::Device(torch::kCUDA), false);
    auto blocks_non_contig = torch::Tensor::make({4, 16}, torch::kFloat32, torch::Device(torch::kCUDA), false);

    py::array_t<int> empty_pairs({}, {0, 2});
    py::array_t<int> empty_zero({}, {0});
    py::array_t<int> valid_pair({1, 2}, {1, 2});
    py::array_t<int> oob_src({4, 1}, {1, 2});
    py::array_t<int> oob_dst({1, 4}, {1, 2});
    py::array_t<int> neg_src({-1, 1}, {1, 2});
    py::array_t<int> neg_dst({1, -1}, {1, 2});

    // 1. Non-contiguous states -> FAIL_CLOSED.
    expect_fail_closed("clone_states non-contiguous states", [&] {
        (void)clone_and_zero_states_and_blocks(states_non_contig, blocks_ok, valid_pair, empty_pairs, empty_zero);
    });

    // 2. Non-contiguous blocks -> FAIL_CLOSED.
    expect_fail_closed("clone_blocks non-contiguous blocks", [&] {
        (void)clone_and_zero_states_and_blocks(states_ok, blocks_non_contig, empty_pairs, valid_pair, empty_zero);
    });

    // 3. src/dst >= size(0) or < 0 for states -> FAIL_CLOSED.
    expect_fail_closed("clone_states src >= size(0)", [&] {
        (void)clone_and_zero_states_and_blocks(states_ok, blocks_ok, oob_src, empty_pairs, empty_zero);
    });
    expect_fail_closed("clone_states dst >= size(0)", [&] {
        (void)clone_and_zero_states_and_blocks(states_ok, blocks_ok, oob_dst, empty_pairs, empty_zero);
    });
    expect_fail_closed("clone_states src < 0", [&] {
        (void)clone_and_zero_states_and_blocks(states_ok, blocks_ok, neg_src, empty_pairs, empty_zero);
    });
    expect_fail_closed("clone_states dst < 0", [&] {
        (void)clone_and_zero_states_and_blocks(states_ok, blocks_ok, neg_dst, empty_pairs, empty_zero);
    });

    // 4. src/dst >= size(0) or < 0 for blocks -> FAIL_CLOSED.
    expect_fail_closed("clone_blocks src >= size(0)", [&] {
        (void)clone_and_zero_states_and_blocks(states_ok, blocks_ok, empty_pairs, oob_src, empty_zero);
    });
    expect_fail_closed("clone_blocks dst >= size(0)", [&] {
        (void)clone_and_zero_states_and_blocks(states_ok, blocks_ok, empty_pairs, oob_dst, empty_zero);
    });
    expect_fail_closed("clone_blocks dst < 0", [&] {
        (void)clone_and_zero_states_and_blocks(states_ok, blocks_ok, empty_pairs, neg_dst, empty_zero);
    });

    if (!g_copy_calls.empty()) {
        std::cerr << "cuda_copy_async was invoked on invalid state/block clone!\n";
        return 1;
    }

    // 5. Positive control: valid contiguous tensors with in-bounds (src, dst) invoke cuda_copy_async
    //    and consecutive calls preserve integrity of the first returned NumPy arrays (no static buffer aliasing).
    py::array_t<int> pair_states_1({1, 2}, {1, 2});
    py::array_t<int> pair_blocks_1({2, 3}, {1, 2});
    auto ret1 = clone_and_zero_states_and_blocks(states_ok, blocks_ok, pair_states_1, pair_blocks_1, empty_zero);
    if (g_copy_calls.size() != 2) {
        std::cerr << "expected 2 cuda_copy_async calls, got " << g_copy_calls.size() << "\n";
        return 1;
    }
    const size_t expected_state_bytes = states_ok[0].nbytes();
    const size_t expected_block_bytes = blocks_ok[0].nbytes();
    if (g_copy_calls[0].size != expected_state_bytes || g_copy_calls[1].size != expected_block_bytes) {
        std::cerr << "unexpected copy byte sizes\n";
        return 1;
    }

    py::array_t<int> pair_states_2({3, 0}, {1, 2});
    py::array_t<int> pair_blocks_2({0, 1}, {1, 2});
    auto ret2 = clone_and_zero_states_and_blocks(states_ok, blocks_ok, pair_states_2, pair_blocks_2, empty_zero);

    const auto &rel1_states = ret1.get<py::array_t<int>>(0);
    const auto &rel1_blocks = ret1.get<py::array_t<int>>(1);
    const auto &rel2_states = ret2.get<py::array_t<int>>(0);
    const auto &rel2_blocks = ret2.get<py::array_t<int>>(1);
    if (rel1_states.size() != 1 || rel1_states.data()[0] != 1 || rel1_blocks.size() != 1 || rel1_blocks.data()[0] != 2) {
        std::cerr << "first clone_and_zero_states_and_blocks return was clobbered by second call!\n";
        return 1;
    }
    if (rel2_states.size() != 1 || rel2_states.data()[0] != 3 || rel2_blocks.size() != 1 || rel2_blocks.data()[0] != 0) {
        std::cerr << "second clone_and_zero_states_and_blocks return mismatch!\n";
        return 1;
    }
    return 0;
}

struct TrackedOutput {
    static inline int destroyed_count = 0;
    int value = 0;
    explicit TrackedOutput(int v) : value(v) {}
    ~TrackedOutput() { ++destroyed_count; }
};

static int test_request_output_pool_ownership_and_destructor() {
    // (a) RequestOutputPool::release negative cases: null, out-of-pool, misaligned, double-free, non-contiguous, 2D.
    RequestOutputPool pool;
    const uint64_t live_ptr = pool.allocate(
        "req-pool", 4, 77, "", false, 64, -0.1f, 1.0f, -1.0f, std::vector<float>{}, std::vector<int>{}, 1, PromptLogprobs{});

    // Null pointer -> FAIL_CLOSED.
    py::array_t<uint64_t, py::array::c_style> null_arr(std::vector<uint64_t>{0}, {1});
    expect_fail_closed("RequestOutputPool::release null ptr", [&] { pool.release(null_arr); });

    // Out-of-pool pointer -> FAIL_CLOSED.
    int stack_dummy = 123;
    py::array_t<uint64_t, py::array::c_style> foreign_arr(
        std::vector<uint64_t>{reinterpret_cast<uint64_t>(&stack_dummy)}, {1});
    expect_fail_closed("RequestOutputPool::release out-of-pool ptr", [&] { pool.release(foreign_arr); });

    // Misaligned pointer inside pool -> FAIL_CLOSED.
    py::array_t<uint64_t, py::array::c_style> misaligned_arr(std::vector<uint64_t>{live_ptr + 1}, {1});
    expect_fail_closed("RequestOutputPool::release misaligned ptr", [&] { pool.release(misaligned_arr); });

    // Non-contiguous 1D NumPy array -> FAIL_CLOSED.
    auto strided_ptrs = py::array_t<uint64_t, py::array::c_style>::make_strided(
        std::vector<uint64_t>{live_ptr, 0}, {1}, {static_cast<py::ssize_t>(2 * sizeof(uint64_t))});
    expect_fail_closed("RequestOutputPool::release non-contiguous array", [&] { pool.release(strided_ptrs); });

    // 2D NumPy array -> FAIL_CLOSED.
    py::array_t<uint64_t, py::array::c_style> arr_2d(std::vector<uint64_t>{live_ptr}, {1, 1});
    expect_fail_closed("RequestOutputPool::release 2D array", [&] { pool.release(arr_2d); });

    // Duplicate pointer in the same batch (atomic double-free) -> FAIL_CLOSED, slot stays live.
    py::array_t<uint64_t, py::array::c_style> dup_batch(std::vector<uint64_t>{live_ptr, live_ptr}, {2});
    expect_fail_closed("RequestOutputPool::release duplicate in batch", [&] { pool.release(dup_batch); });
    if (pool.live_count() != 1) {
        std::cerr << "expected live_count() == 1 after rejected duplicate batch, got " << pool.live_count() << "\n";
        return 1;
    }

    // pybind_output.cpp validator accepts live ptr, rejects null/misaligned/foreign.
    if (RequestOutputPool::validate_live_ptr_any_pool(live_ptr)->token_id != 77) {
        std::cerr << "validate_live_ptr_any_pool failed on live ptr\n";
        return 1;
    }
    expect_fail_closed("validate_live_ptr_any_pool null", [] { (void)RequestOutputPool::validate_live_ptr_any_pool(0); });
    expect_fail_closed("validate_live_ptr_any_pool misaligned",
        [&] { (void)RequestOutputPool::validate_live_ptr_any_pool(live_ptr + 1); });
    expect_fail_closed("validate_live_ptr_any_pool foreign",
        [&] { (void)RequestOutputPool::validate_live_ptr_any_pool(reinterpret_cast<uint64_t>(&stack_dummy)); });

    // Valid release succeeds, followed by double-free & use-after-free -> FAIL_CLOSED.
    py::array_t<uint64_t, py::array::c_style> valid_arr(std::vector<uint64_t>{live_ptr}, {1});
    pool.release(valid_arr);
    if (pool.live_count() != 0) {
        std::cerr << "expected live_count() == 0 after release, got " << pool.live_count() << "\n";
        return 1;
    }
    expect_fail_closed("RequestOutputPool::release double-free", [&] { pool.release(valid_arr); });
    expect_fail_closed("validate_live_ptr_any_pool use-after-free",
        [&] { (void)RequestOutputPool::validate_live_ptr_any_pool(live_ptr); });

    // (b) ~BasicRequestOutputPool() destroys all still-live objects.
    TrackedOutput::destroyed_count = 0;
    {
        BasicRequestOutputPool<TrackedOutput> tracked_pool;
        uint64_t p1 = tracked_pool.allocate(10);
        (void)tracked_pool.allocate(20);
        (void)tracked_pool.allocate(30);
        py::array_t<uint64_t, py::array::c_style> rel_one(std::vector<uint64_t>{p1}, {1});
        tracked_pool.release(rel_one);
        if (TrackedOutput::destroyed_count != 1 || tracked_pool.live_count() != 2) {
            std::cerr << "unexpected destructor/live count before pool destruction\n";
            return 1;
        }
    }
    if (TrackedOutput::destroyed_count != 3) {
        std::cerr << "expected ~RequestOutputPool() to destroy 2 remaining live objects (total 3), got "
                  << TrackedOutput::destroyed_count << "\n";
        return 1;
    }
    return 0;
}

struct TrackedPoolObj : public deepinfer::EnableObjectPool {
    static inline int destroyed_count = 0;
    int id = 0;
    TrackedPoolObj(int v, bool pooled) : deepinfer::EnableObjectPool(pooled), id(v) {}
    ~TrackedPoolObj() { ++destroyed_count; }
};

static int test_object_pool_py_object_guards() {
    TrackedPoolObj::destroyed_count = 0;
    deepinfer::ObjectPoolPyObject<TrackedPoolObj> pool_a;
    deepinfer::ObjectPoolPyObject<TrackedPoolObj> pool_b;

    py::object obj_a = pool_a.allocate(1);
    py::object obj_b = pool_b.allocate(2);

    // Foreign pooled object (allocated by pool_b, released to pool_a) -> FAIL_CLOSED.
    py::iterable foreign_batch;
    foreign_batch.items.push_back(obj_b);
    expect_fail_closed("ObjectPoolPyObject::release foreign pooled object", [&] { pool_a.release(foreign_batch); });

    // Non-pooled object (allocated_from_object_pool_ == false) is skipped safely.
    TrackedPoolObj non_pooled(3, false);
    py::iterable non_pooled_batch;
    non_pooled_batch.items.push_back(py::cast(&non_pooled, py::return_value_policy::reference));
    pool_a.release(non_pooled_batch);
    if (TrackedPoolObj::destroyed_count != 0) {
        std::cerr << "non-pooled object should not be destroyed by ObjectPoolPyObject::release\n";
        return 1;
    }

    // Valid release succeeds once; second release (double-free) -> FAIL_CLOSED.
    py::iterable batch_a;
    batch_a.items.push_back(obj_a);
    pool_a.release(batch_a);
    if (TrackedPoolObj::destroyed_count != 1 || pool_a.live_count() != 0) {
        std::cerr << "expected TrackedPoolObj destroyed_count == 1 after release\n";
        return 1;
    }
    expect_fail_closed("ObjectPoolPyObject::release double-free", [&] { pool_a.release(batch_a); });

    // Release obj_b cleanly and free raw allocations so ASan/LSan stays clean.
    py::iterable batch_b;
    batch_b.items.push_back(obj_b);
    pool_b.release(batch_b);
    ::operator delete(obj_a.cast<TrackedPoolObj *>());
    ::operator delete(obj_b.cast<TrackedPoolObj *>());
    return 0;
}

static int test_mtp_varlen_update_runtime_bounds() {
    MTPVarlen mtp;

    // 1. Empty curve -> FAIL_CLOSED.
    expect_fail_closed("MTPVarlen::update_runtime empty curve", [&] { mtp.update_runtime(1, 4, 10.0, 1.0); });

    mtp.set_decode_perf_curve({{1, 1.0f}, {4, 2.0f}, {8, 3.5f}});

    // 2. graph_size <= 0 -> FAIL_CLOSED.
    expect_fail_closed("MTPVarlen::update_runtime graph_size == 0", [&] { mtp.update_runtime(1, 0, 10.0, 1.0); });
    expect_fail_closed("MTPVarlen::update_runtime graph_size < 0", [&] { mtp.update_runtime(1, -2, 10.0, 1.0); });

    // 3. graph_size > max_curve -> FAIL_CLOSED.
    expect_fail_closed("MTPVarlen::update_runtime graph_size > max_curve", [&] { mtp.update_runtime(1, 16, 10.0, 1.0); });

    // 4. Positive control: valid graph_size within curve succeeds.
    mtp.update_runtime(1, 1, 1.5, 0.2);
    mtp.update_runtime(2, 4, 2.8, 0.3);
    mtp.update_runtime(4, 8, 4.3, 0.4);
    return 0;
}

int main() {
    if (test_build_request_outputs_boundaries() != 0) return 1;
    if (test_scheduler_process_outputs_and_fork_seq_boundaries() != 0) return 1;
    if (test_clone_and_zero_states_and_blocks_boundaries() != 0) return 1;
    if (test_request_output_pool_ownership_and_destructor() != 0) return 1;
    if (test_object_pool_py_object_guards() != 0) return 1;
    if (test_mtp_varlen_update_runtime_bounds() != 0) return 1;
    return 0;
}
"""


def _find_cxx_compiler() -> str:
    for candidate in ("g++", "clang++", "c++"):
        resolved = shutil.which(candidate)
        if resolved:
            return resolved
    pytest.fail("FAIL_CLOSED: nenhum compilador C++20 (g++/clang++/c++) encontrado")


def test_asc_round_up_page_size_overflow(tmp_path: Path) -> None:
    """Compila e executa `csrc/asc_utils.cpp` real validando proteção contra overflow em `checked_round_up_page_size`."""
    compiler = _find_cxx_compiler()
    stub_inc = tmp_path / "stubs"
    (stub_inc / "torch").mkdir(parents=True)
    (stub_inc / "third_party" / "acl" / "inc" / "acl").mkdir(parents=True)
    (stub_inc / "torch_npu" / "csrc" / "core" / "npu").mkdir(parents=True)
    (stub_inc / "torch_npu" / "csrc" / "aten" / "common").mkdir(parents=True)

    (stub_inc / "torch" / "extension.h").write_text(_ASC_TORCH_EXTENSION_H, encoding="utf-8")
    (stub_inc / "third_party" / "acl" / "inc" / "acl" / "acl.h").write_text(_ASC_ACL_H, encoding="utf-8")
    (stub_inc / "torch_npu" / "csrc" / "core" / "npu" / "NPUCachingAllocator.h").write_text(_ASC_NPU_ALLOC_H, encoding="utf-8")
    (stub_inc / "torch_npu" / "csrc" / "core" / "npu" / "NPUStream.h").write_text(_ASC_NPU_STREAM_H, encoding="utf-8")
    (stub_inc / "torch_npu" / "csrc" / "aten" / "common" / "from_blob.h").write_text("#pragma once\n", encoding="utf-8")

    harness = tmp_path / "asc_harness.cpp"
    harness.write_text(_ASC_HARNESS_CPP, encoding="utf-8")
    binary = tmp_path / "asc_harness"

    cmd = [
        compiler,
        "-std=c++20",
        "-O2",
        "-Wall",
        "-Wextra",
        "-DWITH_NPU",
        "-I",
        str(stub_inc),
        "-I",
        str(_CSRC_DIR),
        str(_CSRC_DIR / "asc_utils.cpp"),
        str(harness),
        "-o",
        str(binary),
    ]
    res_compile = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res_compile.returncode == 0, f"Falha ao compilar csrc/asc_utils.cpp:\n{res_compile.stderr}"

    res_run = subprocess.run([str(binary)], capture_output=True, text=True, check=False)
    assert res_run.returncode == 0, f"Harness asc_utils falhou:\nSTDOUT:\n{res_run.stdout}\nSTDERR:\n{res_run.stderr}"


def test_deepinfer_output_and_scheduler_tensor_boundaries(tmp_path: Path) -> None:
    """Compila e executa `outputs.hpp` e `scheduler.hpp` reais validando contratos fail-closed de fronteira."""
    compiler = _find_cxx_compiler()
    stub_inc = tmp_path / "stubs"
    (stub_inc / "torch" / "csrc" / "distributed" / "c10d").mkdir(parents=True)
    (stub_inc / "pybind11").mkdir(parents=True)

    (stub_inc / "torch" / "extension.h").write_text(_ENGINE_TORCH_EXTENSION_H, encoding="utf-8")
    (stub_inc / "torch" / "torch.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")
    (stub_inc / "torch" / "csrc" / "distributed" / "c10d" / "ProcessGroup.hpp").write_text(
        "#pragma once\n#include <torch/extension.h>\n",
        encoding="utf-8",
    )
    (stub_inc / "pybind11" / "pybind11.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")
    (stub_inc / "pybind11" / "numpy.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")

    harness = tmp_path / "engine_harness.cpp"
    harness.write_text(_ENGINE_HARNESS_CPP, encoding="utf-8")
    binary = tmp_path / "engine_harness"

    cmd = [
        compiler,
        "-std=c++20",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Wno-unused-parameter",
        "-I",
        str(stub_inc),
        "-I",
        str(_CSRC_DIR),
        str(harness),
        "-o",
        str(binary),
    ]
    res_compile = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res_compile.returncode == 0, f"Falha ao compilar outputs.hpp/scheduler.hpp:\n{res_compile.stderr}"

    res_run = subprocess.run([str(binary)], capture_output=True, text=True, check=False)
    assert res_run.returncode == 0, f"Harness outputs/scheduler falhou:\nSTDOUT:\n{res_run.stdout}\nSTDERR:\n{res_run.stderr}"


_GRAPH_TIMER_TORCH_EXTENSION_H = r"""
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace deepinfer_gt_stub {

template <typename... Args>
inline std::string format_check_msg(Args &&...args) {
    std::ostringstream oss;
    (oss << ... << std::forward<Args>(args));
    return oss.str();
}

struct RegisteredClass {
    std::string name;
    bool unique_ptr_holder = false;
};

inline std::vector<RegisteredClass> g_registered_classes;

inline void reset_pybind_registry() { g_registered_classes.clear(); }

} // namespace deepinfer_gt_stub

#define TORCH_CHECK(cond, ...)                                                                  \
    do {                                                                                        \
        if (!(cond)) {                                                                          \
            throw std::runtime_error(::deepinfer_gt_stub::format_check_msg(__VA_ARGS__));       \
        }                                                                                       \
    } while (0)

namespace pybind11 {

struct gil_scoped_release {};

template <typename... Guards>
struct call_guard {};

template <size_t Nurse, size_t Patient>
struct keep_alive {};

struct is_operator {};

struct arg {
    explicit arg(const char *) {}
};

template <typename... Args>
struct init {};

class object {
public:
    object() : none_(true) {}
    explicit object(bool is_none) : none_(is_none) {}

    bool is_none() const { return none_; }

    object attr(const char *name) const {
        object res(false);
        auto it = int64_attrs_.find(name);
        if (it != int64_attrs_.end()) {
            res.callable_value_ = it->second;
            res.has_callable_value_ = true;
        }
        return res;
    }

    object operator()() const {
        object res(false);
        res.callable_value_ = callable_value_;
        res.has_callable_value_ = has_callable_value_;
        return res;
    }

    template <typename T>
    T cast() const {
        if constexpr (std::is_same_v<T, int64_t>) {
            return callable_value_;
        } else {
            return static_cast<T>(callable_value_);
        }
    }

    void set_int64_method(const char *name, int64_t value) {
        none_ = false;
        int64_attrs_[name] = value;
    }

    void set_owner_token(std::shared_ptr<void> token) {
        none_ = false;
        owner_token_ = std::move(token);
    }

    long owner_use_count() const { return owner_token_.use_count(); }

private:
    bool none_ = true;
    std::unordered_map<std::string, int64_t> int64_attrs_;
    int64_t callable_value_ = 0;
    bool has_callable_value_ = false;
    std::shared_ptr<void> owner_token_;
};

inline object none() { return object(true); }

class module {
public:
    template <typename... Args>
    module &def(const char *, Args &&...) {
        return *this;
    }
};

struct DefaultHolder {};

template <typename T, typename Holder = DefaultHolder>
class class_ {
public:
    class_(module &, const char *name) {
        ::deepinfer_gt_stub::g_registered_classes.push_back(
            {std::string(name), std::is_same_v<Holder, std::unique_ptr<T>>});
    }

    template <typename... Args>
    class_ &def(Args &&...) {
        return *this;
    }
};

} // namespace pybind11
"""

_GRAPH_TIMER_CUDA_RUNTIME_H = r"""
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

struct CUevent_st {
    int id;
};
struct CUstream_st {
    int id;
};
struct CUgraph_st {
    int id;
};
struct CUgraphExec_st {
    int id;
};
struct CUgraphNode_st {
    int id;
};

using cudaEvent_t = CUevent_st *;
using cudaStream_t = CUstream_st *;
using cudaGraph_t = CUgraph_st *;
using cudaGraphExec_t = CUgraphExec_st *;
using cudaGraphNode_t = CUgraphNode_st *;

enum cudaError_t {
    cudaSuccess = 0,
    cudaErrorInvalidValue = 1,
    cudaErrorMemoryAllocation = 2,
    cudaErrorCudartUnloading = 4,
    cudaErrorNotReady = 600,
};

enum cudaGraphNodeType {
    cudaGraphNodeTypeKernel = 0,
    cudaGraphNodeTypeEventRecord = 4,
};

inline constexpr unsigned int cudaEventRecordDefault = 0;
inline constexpr unsigned int cudaEventRecordExternal = 1;

namespace deepinfer_cuda_stub {

inline int g_create_calls = 0;
inline int g_destroy_calls = 0;
inline int g_record_calls = 0;
inline int g_sync_calls = 0;
inline int g_query_calls = 0;
inline int g_elapsed_calls = 0;
inline int g_get_last_error_calls = 0;
inline int g_set_event_calls = 0;
inline int g_cuda_api_calls_on_null = 0;
inline cudaError_t g_next_create_error = cudaSuccess;
inline cudaError_t g_next_destroy_error = cudaSuccess;
inline bool g_create_returns_null = false;
inline bool g_get_event_returns_null = false;
inline bool g_get_nodes_returns_null = false;
inline cudaError_t g_query_result = cudaSuccess;
inline cudaStream_t g_last_record_stream = nullptr;
inline unsigned int g_last_record_flags = 0;
inline cudaEvent_t g_last_set_event = nullptr;
inline cudaEvent_t g_node_event = nullptr;
inline std::vector<cudaEvent_t> g_destroyed_events;
inline std::vector<CUevent_st> g_event_pool(16);
inline int g_next_event_idx = 0;
inline CUgraphNode_st g_kernel_node{10};
inline CUgraphNode_st g_record_node{20};

inline void reset() {
    g_create_calls = 0;
    g_destroy_calls = 0;
    g_record_calls = 0;
    g_sync_calls = 0;
    g_query_calls = 0;
    g_elapsed_calls = 0;
    g_get_last_error_calls = 0;
    g_set_event_calls = 0;
    g_cuda_api_calls_on_null = 0;
    g_next_create_error = cudaSuccess;
    g_next_destroy_error = cudaSuccess;
    g_create_returns_null = false;
    g_get_event_returns_null = false;
    g_get_nodes_returns_null = false;
    g_query_result = cudaSuccess;
    g_last_record_stream = nullptr;
    g_last_record_flags = 0;
    g_last_set_event = nullptr;
    g_node_event = nullptr;
    g_destroyed_events.clear();
    g_next_event_idx = 0;
    for (int i = 0; i < static_cast<int>(g_event_pool.size()); ++i) {
        g_event_pool[i].id = i + 1;
    }
}

} // namespace deepinfer_cuda_stub

inline cudaError_t cudaGetLastError() {
    ::deepinfer_cuda_stub::g_get_last_error_calls++;
    return cudaSuccess;
}

inline cudaError_t cudaEventCreate(cudaEvent_t *event) {
    ::deepinfer_cuda_stub::g_create_calls++;
    if (::deepinfer_cuda_stub::g_next_create_error != cudaSuccess) {
        cudaError_t err = ::deepinfer_cuda_stub::g_next_create_error;
        ::deepinfer_cuda_stub::g_next_create_error = cudaSuccess;
        return err;
    }
    if (::deepinfer_cuda_stub::g_create_returns_null) {
        *event = nullptr;
        return cudaSuccess;
    }
    *event = &::deepinfer_cuda_stub::g_event_pool[::deepinfer_cuda_stub::g_next_event_idx++];
    return cudaSuccess;
}

inline cudaError_t cudaEventDestroy(cudaEvent_t event) {
    ::deepinfer_cuda_stub::g_destroy_calls++;
    if (event == nullptr) {
        ::deepinfer_cuda_stub::g_cuda_api_calls_on_null++;
        return cudaErrorInvalidValue;
    }
    ::deepinfer_cuda_stub::g_destroyed_events.push_back(event);
    cudaError_t err = ::deepinfer_cuda_stub::g_next_destroy_error;
    ::deepinfer_cuda_stub::g_next_destroy_error = cudaSuccess;
    return err;
}

inline cudaError_t cudaEventRecordWithFlags(cudaEvent_t event, cudaStream_t stream, unsigned int flags) {
    ::deepinfer_cuda_stub::g_record_calls++;
    if (event == nullptr) {
        ::deepinfer_cuda_stub::g_cuda_api_calls_on_null++;
        return cudaErrorInvalidValue;
    }
    ::deepinfer_cuda_stub::g_last_record_stream = stream;
    ::deepinfer_cuda_stub::g_last_record_flags = flags;
    return cudaSuccess;
}

inline cudaError_t cudaEventSynchronize(cudaEvent_t event) {
    ::deepinfer_cuda_stub::g_sync_calls++;
    if (event == nullptr) {
        ::deepinfer_cuda_stub::g_cuda_api_calls_on_null++;
        return cudaErrorInvalidValue;
    }
    return cudaSuccess;
}

inline cudaError_t cudaEventQuery(cudaEvent_t event) {
    ::deepinfer_cuda_stub::g_query_calls++;
    if (event == nullptr) {
        ::deepinfer_cuda_stub::g_cuda_api_calls_on_null++;
        return cudaErrorInvalidValue;
    }
    return ::deepinfer_cuda_stub::g_query_result;
}

inline cudaError_t cudaEventElapsedTime(float *ms, cudaEvent_t start, cudaEvent_t end) {
    ::deepinfer_cuda_stub::g_elapsed_calls++;
    if (start == nullptr || end == nullptr) {
        ::deepinfer_cuda_stub::g_cuda_api_calls_on_null++;
        return cudaErrorInvalidValue;
    }
    *ms = 3.25f;
    return cudaSuccess;
}

inline cudaError_t cudaGraphGetNodes(cudaGraph_t graph, cudaGraphNode_t *nodes, size_t *num_nodes) {
    if (graph == nullptr) {
        ::deepinfer_cuda_stub::g_cuda_api_calls_on_null++;
        return cudaErrorInvalidValue;
    }
    if (::deepinfer_cuda_stub::g_get_nodes_returns_null) {
        if (nodes == nullptr) {
            *num_nodes = 1;
        } else {
            nodes[0] = nullptr;
        }
        return cudaSuccess;
    }
    if (nodes == nullptr) {
        *num_nodes = 2;
    } else {
        nodes[0] = &::deepinfer_cuda_stub::g_kernel_node;
        nodes[1] = &::deepinfer_cuda_stub::g_record_node;
    }
    return cudaSuccess;
}

inline cudaError_t cudaGraphNodeGetType(cudaGraphNode_t node, cudaGraphNodeType *type) {
    if (node == nullptr) {
        ::deepinfer_cuda_stub::g_cuda_api_calls_on_null++;
        return cudaErrorInvalidValue;
    }
    *type = (node == &::deepinfer_cuda_stub::g_record_node) ? cudaGraphNodeTypeEventRecord : cudaGraphNodeTypeKernel;
    return cudaSuccess;
}

inline cudaError_t cudaGraphEventRecordNodeGetEvent(cudaGraphNode_t node, cudaEvent_t *event) {
    if (node == nullptr) {
        ::deepinfer_cuda_stub::g_cuda_api_calls_on_null++;
        return cudaErrorInvalidValue;
    }
    *event = ::deepinfer_cuda_stub::g_get_event_returns_null ? nullptr : ::deepinfer_cuda_stub::g_node_event;
    return cudaSuccess;
}

inline cudaError_t cudaGraphExecEventRecordNodeSetEvent(cudaGraphExec_t graph_exec, cudaGraphNode_t node, cudaEvent_t event) {
    ::deepinfer_cuda_stub::g_set_event_calls++;
    if (graph_exec == nullptr || node == nullptr || event == nullptr) {
        ::deepinfer_cuda_stub::g_cuda_api_calls_on_null++;
        return cudaErrorInvalidValue;
    }
    ::deepinfer_cuda_stub::g_last_set_event = event;
    return cudaSuccess;
}
"""

_GRAPH_TIMER_CUDA_EXCEPTION_H = r"""
#pragma once

#include <stdexcept>
#include <string>

#define C10_CUDA_CHECK(expr)                                                                   \
    do {                                                                                       \
        cudaError_t __err = (expr);                                                            \
        if (__err != cudaSuccess) {                                                            \
            throw std::runtime_error("CUDA error: " + std::to_string(static_cast<int>(__err))); \
        }                                                                                      \
    } while (0)
"""

_GRAPH_TIMER_HARNESS_CPP = r"""
#include <cstdint>
#include <functional>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include <cuda_runtime.h>

#include "graph_timer/graph_timer.hpp"

using namespace deepinfer::graph_timer;

static_assert(!std::is_copy_constructible_v<OwnedEventHandle>, "OwnedEventHandle must not be copy-constructible");
static_assert(!std::is_copy_assignable_v<OwnedEventHandle>, "OwnedEventHandle must not be copy-assignable");
static_assert(std::is_move_constructible_v<OwnedEventHandle>, "OwnedEventHandle must be move-constructible");
static_assert(std::is_move_assignable_v<OwnedEventHandle>, "OwnedEventHandle must be move-assignable");
static_assert(std::is_copy_constructible_v<BorrowedEventView>, "BorrowedEventView must be copy-constructible");
static_assert(std::is_copy_assignable_v<BorrowedEventView>, "BorrowedEventView must be copy-assignable");

static void expect_fail_closed(const std::string &label, const std::function<void()> &fn) {
    bool threw = false;
    std::string msg;
    try {
        fn();
    } catch (const std::runtime_error &e) {
        threw = true;
        msg = e.what();
    }
    if (!threw) {
        std::cerr << "EXPECTED FAIL_CLOSED exception for " << label << " but succeeded\n";
        std::exit(1);
    }
    if (msg.find("FAIL_CLOSED") == std::string::npos) {
        std::cerr << "EXPECTED FAIL_CLOSED prefix for " << label << ", got: " << msg << "\n";
        std::exit(1);
    }
}

static py::object make_graph_obj(int64_t raw_graph, int64_t raw_graph_exec) {
    py::object obj(false);
    obj.set_int64_method("raw_cuda_graph", raw_graph);
    obj.set_int64_method("raw_cuda_graph_exec", raw_graph_exec);
    return obj;
}

int main() {
    using namespace deepinfer_cuda_stub;
    using namespace deepinfer_gt_stub;

    // 1. Verify pybind.cpp registers OwnedEventHandle with std::unique_ptr holder and BorrowedEventView.
    reset_pybind_registry();
    pybind11::module mod;
    pymodule_init(mod);
    bool found_owned = false;
    bool found_borrowed = false;
    bool found_legacy = false;
    for (const auto &cls : g_registered_classes) {
        if (cls.name == "OwnedEventHandle") {
            if (!cls.unique_ptr_holder) {
                std::cerr << "OwnedEventHandle must use std::unique_ptr holder in pybind.cpp\n";
                return 1;
            }
            found_owned = true;
        }
        if (cls.name == "BorrowedEventView") {
            found_borrowed = true;
        }
        if (cls.name == "EventHandle") {
            found_legacy = true;
        }
    }
    if (!found_owned || !found_borrowed || found_legacy) {
        std::cerr << "unexpected pybind class registration state\n";
        return 1;
    }

    // 2. RAII lifecycle: scope exit, move construction, move assignment, and non-owning BorrowedEventView.
    reset();
    {
        OwnedEventHandle e1;
        if (g_create_calls != 1 || g_destroy_calls != 0) {
            std::cerr << "expected 1 create and 0 destroys while e1 is alive\n";
            return 1;
        }
        BorrowedEventView v1 = e1.view();
        BorrowedEventView v2 = v1;
        if (!(e1 == v1) || !(v1 == e1) || !(v1 == v2) || e1.hash() != v1.hash()) {
            std::cerr << "OwnedEventHandle and BorrowedEventView identity/hash mismatch\n";
            return 1;
        }
        OwnedEventHandle e2(std::move(e1));
        if (g_destroy_calls != 0) {
            std::cerr << "move construction must not destroy the moved event\n";
            return 1;
        }
        OwnedEventHandle e3;
        if (g_create_calls != 2 || g_destroy_calls != 0) {
            std::cerr << "expected 2 creates and 0 destroys before move assignment\n";
            return 1;
        }
        e3 = std::move(e2);
        if (g_destroy_calls != 1) {
            std::cerr << "move assignment must destroy replaced destination event once, got " << g_destroy_calls << "\n";
            return 1;
        }

        // Moved-from handles (e1, e2) must fail closed on every operation without touching CUDA APIs.
        const int rec_before = g_record_calls;
        const int sync_before = g_sync_calls;
        const int query_before = g_query_calls;
        const int elapsed_before = g_elapsed_calls;
        expect_fail_closed("moved-from record", [&] { e1.record(0x1000, false); });
        expect_fail_closed("moved-from synchronize", [&] { e1.synchronize(); });
        expect_fail_closed("moved-from query", [&] { (void)e1.query(); });
        expect_fail_closed("moved-from elapsed_time(self)", [&] { (void)e1.elapsed_time(e3); });
        expect_fail_closed("moved-from elapsed_time(end)", [&] { (void)e3.elapsed_time(e2); });
        expect_fail_closed("moved-from view", [&] { (void)e1.view(); });
        if (g_record_calls != rec_before || g_sync_calls != sync_before || g_query_calls != query_before ||
            g_elapsed_calls != elapsed_before) {
            std::cerr << "CUDA API invoked on moved-from OwnedEventHandle!\n";
            return 1;
        }
    }
    if (g_destroy_calls != 2) {
        std::cerr << "expected exactly 2 cudaEventDestroy calls after scope exit, got " << g_destroy_calls << "\n";
        return 1;
    }

    // 2b. Destructor tolerates cudaErrorCudartUnloading without throwing or calling cudaGetLastError,
    //     and clears sticky error on non-unloading destroy errors.
    reset();
    {
        OwnedEventHandle unloading_evt;
        g_next_destroy_error = cudaErrorCudartUnloading;
    }
    if (g_destroy_calls != 1 || g_get_last_error_calls != 0) {
        std::cerr << "expected destroy==1 and get_last_error==0 on cudaErrorCudartUnloading\n";
        return 1;
    }
    reset();
    {
        OwnedEventHandle err_evt;
        g_next_destroy_error = cudaErrorInvalidValue;
    }
    if (g_destroy_calls != 1 || g_get_last_error_calls != 1) {
        std::cerr << "expected destroy==1 and get_last_error==1 on non-unloading destroy error\n";
        return 1;
    }

    // 3. Default-constructed null BorrowedEventView and checked_handle(0) must fail closed.
    reset();
    expect_fail_closed("checked_handle(0)", [] { (void)checked_handle<cudaEvent_t>(0, "test_event"); });
    {
        BorrowedEventView null_view;
        OwnedEventHandle live_evt;
        BorrowedEventView live_view = live_evt.view();
        expect_fail_closed("null BorrowedEventView record", [&] { null_view.record(0x1000, false); });
        expect_fail_closed("null BorrowedEventView synchronize", [&] { null_view.synchronize(); });
        expect_fail_closed("null BorrowedEventView query", [&] { (void)null_view.query(); });
        expect_fail_closed("null BorrowedEventView elapsed_time(self)", [&] { (void)null_view.elapsed_time(live_view); });
        expect_fail_closed("null BorrowedEventView elapsed_time(end)", [&] { (void)live_view.elapsed_time(null_view); });
        if (g_record_calls != 0 || g_sync_calls != 0 || g_query_calls != 0 || g_elapsed_calls != 0) {
            std::cerr << "CUDA API invoked on null BorrowedEventView!\n";
            return 1;
        }
    }
    if (g_destroy_calls != 1) {
        std::cerr << "BorrowedEventView destruction must not call cudaEventDestroy\n";
        return 1;
    }

    // 4. cudaEventCreate error/null return and capture_external with stream == 0 must fail closed.
    reset();
    g_next_create_error = cudaErrorMemoryAllocation;
    bool create_threw = false;
    try {
        OwnedEventHandle bad;
        (void)bad;
    } catch (const std::runtime_error &) {
        create_threw = true;
    }
    if (!create_threw || g_destroy_calls != 0) {
        std::cerr << "expected throw and destroy==0 when cudaEventCreate fails\n";
        return 1;
    }

    reset();
    g_create_returns_null = true;
    expect_fail_closed("cudaEventCreate null return", [] { OwnedEventHandle bad; (void)bad; });
    g_create_returns_null = false;
    if (g_destroy_calls != 0) {
        std::cerr << "expected destroy==0 when cudaEventCreate returns null\n";
        return 1;
    }

    {
        OwnedEventHandle e_start;
        OwnedEventHandle e_end;
        expect_fail_closed("capture_external with stream == 0", [&] { e_start.record(0, true); });
        if (g_record_calls != 0) {
            std::cerr << "cudaEventRecordWithFlags called on capture_external with stream == 0\n";
            return 1;
        }
        // Default stream (0) with capture_external == false succeeds with nullptr stream.
        e_start.record(0, false);
        if (g_record_calls != 1 || g_last_record_stream != nullptr || g_last_record_flags != cudaEventRecordDefault) {
            std::cerr << "default stream record failed\n";
            return 1;
        }
        // Non-zero stream with capture_external == true succeeds.
        CUstream_st fake_stream{7};
        e_end.record(reinterpret_cast<int64_t>(&fake_stream), true);
        if (g_record_calls != 2 || g_last_record_stream != &fake_stream || g_last_record_flags != cudaEventRecordExternal) {
            std::cerr << "capture_external non-null stream record failed\n";
            return 1;
        }
        e_start.synchronize();
        g_query_result = cudaErrorNotReady;
        if (e_start.query() || g_get_last_error_calls != 1) {
            std::cerr << "query not-ready did not return false and clear sticky error\n";
            return 1;
        }
        g_query_result = cudaSuccess;
        if (!e_start.query()) {
            std::cerr << "query ready did not return true\n";
            return 1;
        }
        if (e_start.elapsed_time(e_end) != 3.25f) {
            std::cerr << "elapsed_time mismatch\n";
            return 1;
        }
    }

    // 5. GraphHandle and EventRecordNodeHandle null guards, graph_owner retention, and positive flow.
    reset();
    CUgraph_st fake_graph{1};
    CUgraphExec_st fake_graph_exec{2};
    const int64_t raw_g = reinterpret_cast<int64_t>(&fake_graph);
    const int64_t raw_ge = reinterpret_cast<int64_t>(&fake_graph_exec);

    expect_fail_closed("GraphHandle(None)", [] { GraphHandle gh(py::none()); (void)gh; });
    expect_fail_closed("GraphHandle null raw_cuda_graph", [&] { GraphHandle gh(make_graph_obj(0, raw_ge)); (void)gh; });
    expect_fail_closed("GraphHandle null raw_cuda_graph_exec", [&] { GraphHandle gh(make_graph_obj(raw_g, 0)); (void)gh; });

    int graph_owner_destroyed = 0;
    {
        std::vector<EventRecordNodeHandle> nodes;
        {
            py::object py_graph = make_graph_obj(raw_g, raw_ge);
            py_graph.set_owner_token(std::shared_ptr<void>(
                reinterpret_cast<void *>(0x1), [&](void *) { ++graph_owner_destroyed; }));

            GraphHandle gh(py_graph);
            g_get_nodes_returns_null = true;
            expect_fail_closed("GraphHandle::get_event_record_nodes null node", [&] { (void)gh.get_event_record_nodes(); });
            g_get_nodes_returns_null = false;

            nodes = gh.get_event_record_nodes();
        }
        // GraphHandle and local py_graph dropped, but EventRecordNodeHandle keeps graph_owner_ alive.
        if (nodes.size() != 1 || graph_owner_destroyed != 0 || nodes[0].graph_owner().is_none()) {
            std::cerr << "EventRecordNodeHandle failed to retain graph_owner_ alive\n";
            return 1;
        }

        g_get_event_returns_null = true;
        expect_fail_closed("EventRecordNodeHandle::get_event null", [&] { (void)nodes[0].get_event(); });
        g_get_event_returns_null = false;

        {
            OwnedEventHandle original;
            OwnedEventHandle replacement;
            OwnedEventHandle moved_target(std::move(replacement));
            g_node_event = &g_event_pool[0];

            BorrowedEventView borrowed = nodes[0].get_event();
            if (!(borrowed == original) || !(original == borrowed) || borrowed.hash() != original.hash()) {
                std::cerr << "EventRecordNodeHandle::get_event view did not match original OwnedEventHandle\n";
                return 1;
            }
            // Reject moved-from OwnedEventHandle in set_event without touching CUDA API.
            expect_fail_closed("EventRecordNodeHandle::set_event moved-from", [&] { nodes[0].set_event(replacement); });
            if (g_set_event_calls != 0) {
                std::cerr << "cudaGraphExecEventRecordNodeSetEvent called on moved-from handle\n";
                return 1;
            }
            nodes[0].set_event(moved_target);
            if (g_set_event_calls != 1 || g_last_set_event != &g_event_pool[1]) {
                std::cerr << "EventRecordNodeHandle::set_event did not pass replacement handle\n";
                return 1;
            }

            // Moved-from EventRecordNodeHandle fails closed on get_event() and set_event().
            EventRecordNodeHandle moved_node = std::move(nodes[0]);
            expect_fail_closed("moved-from EventRecordNodeHandle::get_event", [&] { (void)nodes[0].get_event(); });
            expect_fail_closed("moved-from EventRecordNodeHandle::set_event", [&] { nodes[0].set_event(moved_target); });
            (void)moved_node.get_event();
        }
        if (g_destroy_calls != 2) {
            std::cerr << "expected 2 cudaEventDestroy calls (and 0 from BorrowedEventView), got " << g_destroy_calls << "\n";
            return 1;
        }
    }
    if (graph_owner_destroyed != 1) {
        std::cerr << "expected graph_owner_destroyed == 1 after EventRecordNodeHandle dropped, got "
                  << graph_owner_destroyed << "\n";
        return 1;
    }
    if (g_cuda_api_calls_on_null != 0) {
        std::cerr << "CUDA API was invoked with null handle " << g_cuda_api_calls_on_null << " time(s)\n";
        return 1;
    }

    return 0;
}
"""

_GRAPH_TIMER_NPU_HARNESS_CPP = r"""
#include <type_traits>

#include "graph_timer/graph_timer.hpp"

using namespace deepinfer::graph_timer;

static_assert(!std::is_copy_constructible_v<OwnedEventHandle>, "OwnedEventHandle must not be copy-constructible under WITH_NPU");
static_assert(!std::is_copy_assignable_v<OwnedEventHandle>, "OwnedEventHandle must not be copy-assignable under WITH_NPU");
static_assert(std::is_move_constructible_v<OwnedEventHandle>, "OwnedEventHandle must be move-constructible under WITH_NPU");
static_assert(std::is_copy_constructible_v<BorrowedEventView>, "BorrowedEventView must be copy-constructible under WITH_NPU");

int main() {
    pybind11::module mod;
    pymodule_init(mod);
    return 0;
}
"""


def test_graph_timer_event_handle_raii_and_null_guards(tmp_path: Path) -> None:
    """Compila e executa `graph_timer_cuda.cpp`, `graph_timer_asc.cpp` e `pybind.cpp` reais.

    Valida RAII move-only em `OwnedEventHandle` (`std::unique_ptr` com `cudaEventDestroy` e
    tolerância a `cudaErrorCudartUnloading`), view não-proprietária `BorrowedEventView`,
    guardas fail-closed em todo `reinterpret_cast`, retenção de `graph_owner_` em
    `EventRecordNodeHandle` e adaptação de `deepinfer/timer.py`.
    """
    compiler = _find_cxx_compiler()
    stub_inc = tmp_path / "stubs"
    (stub_inc / "torch").mkdir(parents=True)
    (stub_inc / "c10" / "cuda").mkdir(parents=True)

    (stub_inc / "torch" / "extension.h").write_text(_GRAPH_TIMER_TORCH_EXTENSION_H, encoding="utf-8")
    (stub_inc / "cuda_runtime.h").write_text(_GRAPH_TIMER_CUDA_RUNTIME_H, encoding="utf-8")
    (stub_inc / "c10" / "cuda" / "CUDAException.h").write_text(_GRAPH_TIMER_CUDA_EXCEPTION_H, encoding="utf-8")

    # 1. CUDA build: real graph_timer_cuda.cpp + pybind.cpp + harness.
    cuda_harness = tmp_path / "graph_timer_cuda_harness.cpp"
    cuda_harness.write_text(_GRAPH_TIMER_HARNESS_CPP, encoding="utf-8")
    cuda_bin = tmp_path / "graph_timer_cuda_harness"
    cmd_cuda = [
        compiler,
        "-std=c++20",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Wno-unused-parameter",
        "-I",
        str(stub_inc),
        "-I",
        str(_CSRC_DIR),
        str(_CSRC_DIR / "graph_timer" / "graph_timer_cuda.cpp"),
        str(_CSRC_DIR / "graph_timer" / "pybind.cpp"),
        str(cuda_harness),
        "-o",
        str(cuda_bin),
    ]
    res_compile = subprocess.run(cmd_cuda, capture_output=True, text=True, check=False)
    assert res_compile.returncode == 0, f"Falha ao compilar graph_timer_cuda.cpp/pybind.cpp:\n{res_compile.stderr}"

    res_run = subprocess.run([str(cuda_bin)], capture_output=True, text=True, check=False)
    assert res_run.returncode == 0, f"Harness graph_timer CUDA falhou:\nSTDOUT:\n{res_run.stdout}\nSTDERR:\n{res_run.stderr}"

    # 2. NPU build (-DWITH_NPU): real graph_timer_asc.cpp + pybind.cpp + harness.
    npu_harness = tmp_path / "graph_timer_npu_harness.cpp"
    npu_harness.write_text(_GRAPH_TIMER_NPU_HARNESS_CPP, encoding="utf-8")
    npu_bin = tmp_path / "graph_timer_npu_harness"
    cmd_npu = [
        compiler,
        "-std=c++20",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Wno-unused-parameter",
        "-DWITH_NPU",
        "-I",
        str(stub_inc),
        "-I",
        str(_CSRC_DIR),
        str(_CSRC_DIR / "graph_timer" / "graph_timer_asc.cpp"),
        str(_CSRC_DIR / "graph_timer" / "pybind.cpp"),
        str(npu_harness),
        "-o",
        str(npu_bin),
    ]
    res_npu_compile = subprocess.run(cmd_npu, capture_output=True, text=True, check=False)
    assert res_npu_compile.returncode == 0, f"Falha ao compilar graph_timer_asc.cpp/pybind.cpp (-DWITH_NPU):\n{res_npu_compile.stderr}"

    res_npu_run = subprocess.run([str(npu_bin)], capture_output=True, text=True, check=False)
    assert res_npu_run.returncode == 0, f"Harness graph_timer NPU falhou:\nSTDOUT:\n{res_npu_run.stdout}\nSTDERR:\n{res_npu_run.stderr}"

    # 3. Verify deepinfer/timer.py migrated completely from EventHandle to OwnedEventHandle/BorrowedEventView.
    timer_src = (_DEEPINFER_ROOT / "deepinfer" / "timer.py").read_text(encoding="utf-8")
    assert "OwnedEventHandle" in timer_src
    assert "BorrowedEventView" in timer_src
    assert "EventHandle" not in timer_src.replace("OwnedEventHandle", "")


_V4_ZOS_TORCH_EXTENSION_H = r"""
#pragma once

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <functional>
#include <initializer_list>
#include <memory>
#include <optional>
#include <ostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/types.h>
#include <tuple>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace deepinfer_v4_stub {

template <typename T>
inline void append_check_arg(std::ostringstream &oss, const T &arg) {
    oss << arg;
}

inline void append_check_arg(std::ostringstream &oss, const std::vector<int64_t> &v) {
    oss << "[";
    for (size_t i = 0; i < v.size(); ++i) {
        if (i) oss << ", ";
        oss << v[i];
    }
    oss << "]";
}

inline std::string format_check_msg() { return "TORCH_CHECK failed"; }

template <typename... Args>
inline std::string format_check_msg(Args &&...args) {
    std::ostringstream oss;
    (append_check_arg(oss, std::forward<Args>(args)), ...);
    return oss.str();
}

struct CheckStream {
    bool ok;
    std::ostringstream oss;
    explicit CheckStream(bool condition, const char *expr) : ok(condition) {
        if (!ok) {
            oss << expr << ": ";
        }
    }
    CheckStream(const CheckStream &) = delete;
    template <typename T>
    CheckStream &operator<<(const T &val) {
        if (!ok) {
            oss << val;
        }
        return *this;
    }
    ~CheckStream() noexcept(false) {
        if (!ok) {
            throw std::runtime_error(oss.str());
        }
    }
};

} // namespace deepinfer_v4_stub

#define TORCH_CHECK(cond, ...)                                                                      \
    do {                                                                                            \
        if (!(cond)) {                                                                              \
            throw std::runtime_error(::deepinfer_v4_stub::format_check_msg(__VA_ARGS__));           \
        }                                                                                           \
    } while (0)

#define TORCH_CHECK_EQ(a, b) ::deepinfer_v4_stub::CheckStream((a) == (b), "TORCH_CHECK_EQ failed")
#define TORCH_CHECK_NE(a, b) ::deepinfer_v4_stub::CheckStream((a) != (b), "TORCH_CHECK_NE failed")
#define TORCH_CHECK_GT(a, b) ::deepinfer_v4_stub::CheckStream((a) > (b), "TORCH_CHECK_GT failed")
#define TORCH_CHECK_GE(a, b) ::deepinfer_v4_stub::CheckStream((a) >= (b), "TORCH_CHECK_GE failed")
#define TORCH_CHECK_LT(a, b) ::deepinfer_v4_stub::CheckStream((a) < (b), "TORCH_CHECK_LT failed")
#define TORCH_CHECK_LE(a, b) ::deepinfer_v4_stub::CheckStream((a) <= (b), "TORCH_CHECK_LE failed")

inline int PyGILState_Check() { return 0; }

namespace c10 {

template <typename T>
using optional = std::optional<T>;
inline constexpr std::nullopt_t nullopt = std::nullopt;

enum class DeviceType { CPU, CUDA, PrivateUse1 };

struct Device {
    DeviceType type = DeviceType::CPU;
    Device(DeviceType t = DeviceType::CPU) : type(t) {}
    bool is_cpu() const { return type == DeviceType::CPU; }
    bool is_cuda() const { return type == DeviceType::CUDA; }
};

inline std::ostream &operator<<(std::ostream &os, const Device &d) {
    return os << (d.type == DeviceType::CPU ? "cpu" : (d.type == DeviceType::CUDA ? "cuda" : "privateuse1"));
}

enum class ScalarType { Bool, Byte, Int, Long, Float, Double, UInt64 };

inline std::ostream &operator<<(std::ostream &os, ScalarType st) {
    switch (st) {
        case ScalarType::Bool: return os << "bool";
        case ScalarType::Byte: return os << "uint8";
        case ScalarType::Int: return os << "int32";
        case ScalarType::Long: return os << "int64";
        case ScalarType::Float: return os << "float32";
        case ScalarType::Double: return os << "float64";
        case ScalarType::UInt64: return os << "uint64";
    }
    return os << "unknown";
}

template <typename T>
struct CppTypeToScalarType;
template <> struct CppTypeToScalarType<bool> { static constexpr ScalarType value = ScalarType::Bool; };
template <> struct CppTypeToScalarType<uint8_t> { static constexpr ScalarType value = ScalarType::Byte; };
template <> struct CppTypeToScalarType<int32_t> { static constexpr ScalarType value = ScalarType::Int; };
template <> struct CppTypeToScalarType<int64_t> { static constexpr ScalarType value = ScalarType::Long; };
template <> struct CppTypeToScalarType<float> { static constexpr ScalarType value = ScalarType::Float; };
template <> struct CppTypeToScalarType<double> { static constexpr ScalarType value = ScalarType::Double; };
template <> struct CppTypeToScalarType<uint64_t> { static constexpr ScalarType value = ScalarType::UInt64; };

} // namespace c10

namespace at {

using c10::Device;
using c10::DeviceType;
using c10::ScalarType;
using IntArrayRef = std::vector<int64_t>;

inline std::ostream &operator<<(std::ostream &os, const IntArrayRef &v) {
    os << "[";
    for (size_t i = 0; i < v.size(); ++i) {
        if (i) os << ", ";
        os << v[i];
    }
    return os << "]";
}

struct TensorOptions {
    Device dev = Device(DeviceType::CPU);
    ScalarType dt = ScalarType::Int;
    TensorOptions() = default;
    explicit TensorOptions(ScalarType t) : dt(t) {}
    TensorOptions &device(Device d) { dev = d; return *this; }
    TensorOptions &device(DeviceType d) { dev = Device(d); return *this; }
    TensorOptions &dtype(ScalarType t) { dt = t; return *this; }
    TensorOptions &pinned_memory(bool) { return *this; }
};

template <typename T, size_t N>
struct TensorAccessor {
    T *ptr_ = nullptr;
    const int64_t *sizes_ = nullptr;
    const int64_t *strides_ = nullptr;
    TensorAccessor(T *p, const int64_t *s, const int64_t *st) : ptr_(p), sizes_(s), strides_(st) {}
    T &operator[](int64_t i) const { return ptr_[i]; }
};

template <typename T>
struct TensorAccessor<T, 2> {
    T *ptr_ = nullptr;
    const int64_t *sizes_ = nullptr;
    const int64_t *strides_ = nullptr;
    TensorAccessor(T *p, const int64_t *s, const int64_t *st) : ptr_(p), sizes_(s), strides_(st) {}
    T *operator[](int64_t i) const { return ptr_ + i * (strides_ ? strides_[0] : 1); }
};

inline size_t scalar_itemsize(ScalarType st) {
    switch (st) {
        case ScalarType::Bool: return sizeof(bool);
        case ScalarType::Byte: return sizeof(uint8_t);
        case ScalarType::Int: return sizeof(int32_t);
        case ScalarType::Long: return sizeof(int64_t);
        case ScalarType::Float: return sizeof(float);
        case ScalarType::Double: return sizeof(double);
        case ScalarType::UInt64: return sizeof(uint64_t);
    }
    return 1;
}

class Tensor {
public:
    Tensor() = default;

    static Tensor make(std::vector<int64_t> sizes, ScalarType dtype, Device dev = Device(DeviceType::CPU), bool contiguous = true) {
        Tensor t;
        t.defined_ = true;
        t.sizes_ = std::move(sizes);
        t.dtype_ = dtype;
        t.device_ = dev;
        t.contiguous_ = contiguous;
        int64_t n = 1;
        for (int64_t s : t.sizes_) n *= s;
        t.numel_ = t.sizes_.empty() ? 0 : n;
        t.storage_ = std::make_shared<std::vector<uint8_t>>(static_cast<size_t>(std::max<int64_t>(t.numel_, 1)) * scalar_itemsize(dtype), 0);
        return t;
    }

    bool defined() const { return defined_; }
    Device device() const { return device_; }
    bool is_contiguous() const { return contiguous_; }
    ScalarType scalar_type() const { return dtype_; }
    int64_t dim() const { return static_cast<int64_t>(sizes_.size()); }
    const std::vector<int64_t> &sizes() const { return sizes_; }
    int64_t size(int64_t d) const { return sizes_.at(static_cast<size_t>(d)); }
    int64_t numel() const { return numel_; }
    size_t nbytes() const { return static_cast<size_t>(numel_) * scalar_itemsize(dtype_); }

    void *data_ptr() const { return storage_ ? storage_->data() : nullptr; }
    template <typename T>
    T *data_ptr() const {
        return reinterpret_cast<T *>(data_ptr());
    }
    template <typename T>
    const T *const_data_ptr() const {
        return reinterpret_cast<const T *>(data_ptr());
    }
    template <typename T>
    T *mutable_data_ptr() {
        return reinterpret_cast<T *>(data_ptr());
    }
    template <typename T, size_t N>
    TensorAccessor<T, N> accessor() const {
        return TensorAccessor<T, N>(data_ptr<T>(), sizes_.data(), nullptr);
    }
    template <typename T>
    T item() const {
        return *data_ptr<T>();
    }
    Tensor operator[](int64_t) const { return *this; }
    Tensor &zero_() {
        if (storage_) {
            std::memset(storage_->data(), 0, nbytes());
        }
        return *this;
    }

private:
    bool defined_ = false;
    std::vector<int64_t> sizes_;
    ScalarType dtype_ = ScalarType::Int;
    Device device_ = Device(DeviceType::CPU);
    bool contiguous_ = true;
    int64_t numel_ = 0;
    std::shared_ptr<std::vector<uint8_t>> storage_;
};

} // namespace at

namespace torch {

using at::Device;
using at::IntArrayRef;
using at::ScalarType;
using at::Tensor;
using at::TensorOptions;

inline constexpr c10::DeviceType kCPU = c10::DeviceType::CPU;
inline constexpr c10::DeviceType kCUDA = c10::DeviceType::CUDA;
inline constexpr c10::DeviceType kPrivateUse1 = c10::DeviceType::PrivateUse1;
inline constexpr ScalarType kBool = ScalarType::Bool;
inline constexpr ScalarType kByte = ScalarType::Byte;
inline constexpr ScalarType kInt32 = ScalarType::Int;
inline constexpr ScalarType kInt64 = ScalarType::Long;
inline constexpr ScalarType kFloat32 = ScalarType::Float;

inline Tensor empty(const IntArrayRef &sizes, const TensorOptions &opts = TensorOptions()) {
    return Tensor::make(sizes, opts.dt, opts.dev, true);
}

template <typename T>
inline Tensor full(const IntArrayRef &sizes, T fill_value, const TensorOptions &opts = TensorOptions()) {
    Tensor t = Tensor::make(sizes, opts.dt, opts.dev, true);
    if (opts.dt == ScalarType::Int) {
        std::fill_n(t.mutable_data_ptr<int32_t>(), t.numel(), static_cast<int32_t>(fill_value));
    }
    return t;
}

template <typename T>
inline Tensor tensor(T v, const TensorOptions &opts) {
    Tensor t = Tensor::make({1}, opts.dt, opts.dev, true);
    *t.mutable_data_ptr<T>() = v;
    return t;
}

template <typename Deleter>
inline Tensor from_blob(void *, at::IntArrayRef, Deleter, const TensorOptions &) {
    return Tensor{};
}

} // namespace torch

namespace c10d {
enum class ReduceOp { MIN, MAX, SUM };
struct AllreduceOptions { ReduceOp reduceOp = ReduceOp::MIN; };
struct Work { void wait() {} };
struct ProcessGroup {
    std::string getBackendName() const { return "gloo"; }
    int getSize() const { return 1; }
    int getRank() const { return 0; }
    std::shared_ptr<Work> allreduce(std::vector<at::Tensor> &, const AllreduceOptions &) { return std::make_shared<Work>(); }
};
} // namespace c10d

namespace pybind11 {

using ssize_t = ::ssize_t;

struct gil_scoped_release {};
struct gil_scoped_acquire {};

struct capsule {
    std::shared_ptr<void> owner_;
    capsule() = default;
    template <typename F>
    explicit capsule(F &&) {}
    capsule(void *ptr, void (*deleter)(void *)) : owner_(ptr, deleter) {}
};

enum class return_value_policy { reference };

struct buffer_info {
    void *ptr = nullptr;
    ssize_t itemsize = 0;
    ssize_t size = 0;
    ssize_t ndim = 0;
    std::vector<ssize_t> shape;
    std::vector<ssize_t> strides;
};

struct array {
    static constexpr int c_style = 1;
    static constexpr int forcecast = 2;
    array() = default;
    array(const buffer_info &, const capsule &) {}
};

struct bytes {
    std::string raw;
    bytes() = default;
    bytes(const char *d, size_t n) : raw(d, n) {}
    const bytes *ptr() const { return this; }
};

struct module {
    template <typename... Args>
    module &def(const char *, Args &&...) { return *this; }
};

struct str {
    std::string value;
    str() = default;
    str(const char *s) : value(s ? s : "") {}
    str(std::string s) : value(std::move(s)) {}
};

struct dict;

struct object {
    bool none_ = true;
    std::shared_ptr<void> payload_;
    void *raw_ptr_ = nullptr;
    std::unordered_map<std::string, int> int_attrs_;
    std::unordered_map<std::string, bool> bool_attrs_;
    std::unordered_map<std::string, float> float_attrs_;
    std::unordered_map<std::string, std::string> str_attrs_;
    std::optional<torch::Tensor> tensor_val_;
    std::shared_ptr<std::unordered_map<std::string, object>> dict_val_;
    int64_t int_val_ = 0;

    object() = default;
    explicit object(bool is_none) : none_(is_none) {}
    object(const torch::Tensor &t) : none_(false), tensor_val_(t) {}
    object(int32_t v) : none_(false), int_val_(v) {}
    object(int64_t v) : none_(false), int_val_(v) {}

    bool is_none() const { return none_; }

    object attr(const char *name) const {
        object res(false);
        std::string k(name);
        if (auto it = int_attrs_.find(k); it != int_attrs_.end()) res.int_attrs_["__val__"] = it->second;
        if (auto it = bool_attrs_.find(k); it != bool_attrs_.end()) res.bool_attrs_["__val__"] = it->second;
        if (auto it = float_attrs_.find(k); it != float_attrs_.end()) res.float_attrs_["__val__"] = it->second;
        if (auto it = str_attrs_.find(k); it != str_attrs_.end()) res.str_attrs_["__val__"] = it->second;
        return res;
    }

    object operator()() const { return object(true); }

    template <typename T>
    T cast() const;
};

struct dict : object {
    dict() : object(false) { dict_val_ = std::make_shared<std::unordered_map<std::string, object>>(); }
    explicit dict(std::shared_ptr<std::unordered_map<std::string, object>> m) : object(false) { dict_val_ = std::move(m); }

    bool empty() const { return !dict_val_ || dict_val_->empty(); }
    bool contains(const char *k) const { return dict_val_ && dict_val_->find(k) != dict_val_->end(); }
    object &operator[](const char *k) const { return (*dict_val_)[k]; }
    object &operator[](const str &k) const { return (*dict_val_)[k.value]; }
};

template <typename T>
T object::cast() const {
    if constexpr (std::is_same_v<T, object>) {
        return *this;
    } else if constexpr (std::is_same_v<T, torch::Tensor>) {
        return tensor_val_.value_or(torch::Tensor{});
    } else if constexpr (std::is_same_v<T, dict>) {
        return dict(dict_val_ ? dict_val_ : std::make_shared<std::unordered_map<std::string, object>>());
    } else if constexpr (std::is_pointer_v<T>) {
        return static_cast<T>(raw_ptr_);
    } else if constexpr (std::is_same_v<T, bool>) {
        auto it = bool_attrs_.find("__val__");
        return it != bool_attrs_.end() ? it->second : false;
    } else if constexpr (std::is_same_v<T, int>) {
        auto it = int_attrs_.find("__val__");
        return it != int_attrs_.end() ? it->second : static_cast<int>(int_val_);
    } else if constexpr (std::is_same_v<T, int64_t>) {
        auto it = int_attrs_.find("__val__");
        return it != int_attrs_.end() ? static_cast<int64_t>(it->second) : int_val_;
    } else if constexpr (std::is_same_v<T, uint64_t>) {
        auto it = int_attrs_.find("__val__");
        return it != int_attrs_.end() ? static_cast<uint64_t>(it->second) : static_cast<uint64_t>(int_val_);
    } else if constexpr (std::is_same_v<T, float>) {
        auto it = float_attrs_.find("__val__");
        return it != float_attrs_.end() ? it->second : 0.0f;
    } else if constexpr (std::is_same_v<T, double>) {
        auto it = float_attrs_.find("__val__");
        return it != float_attrs_.end() ? static_cast<double>(it->second) : 0.0;
    } else if constexpr (std::is_same_v<T, std::string>) {
        auto it = str_attrs_.find("__val__");
        return it != str_attrs_.end() ? it->second : std::string{};
    } else {
        return T{};
    }
}

inline object none() { return object(true); }

struct list : object {
    std::vector<object> items;
    list() : object(false) {}
    explicit list(size_t n) : object(false), items(n) {}
    object &operator[](size_t i) { return items[i]; }
    const object &operator[](size_t i) const { return items[i]; }
    size_t size() const { return items.size(); }
};

struct tuple : object {
    std::vector<std::shared_ptr<void>> items;
    tuple() : object(false) {}
    template <typename T>
    const T &get(size_t i) const {
        return *static_cast<const T *>(items.at(i).get());
    }
};

template <typename... Args>
inline tuple make_tuple(Args &&...args) {
    tuple t;
    (t.items.push_back(std::make_shared<std::decay_t<Args>>(std::forward<Args>(args))), ...);
    return t;
}

struct iterable : object {
    std::vector<object> items;
    auto begin() { return items.begin(); }
    auto end() { return items.end(); }
};

template <typename T>
inline object cast(T *ptr, return_value_policy) {
    object obj(false);
    obj.raw_ptr_ = ptr;
    return obj;
}

template <typename T, int ExtraFlags = 0>
class array_t : public object {
public:
    array_t() : object(false) {}
    array_t(std::vector<ssize_t>, std::vector<ssize_t>, const T *, capsule = capsule()) : object(false) {}
    struct UncheckedView {
        const T *ptr = nullptr;
        ssize_t n = 0;
        ssize_t shape(ssize_t) const { return n; }
        const T *data(ssize_t) const { return ptr; }
        T operator()(ssize_t) const { return T{}; }
        T operator()(ssize_t, ssize_t) const { return T{}; }
    };
    template <ssize_t>
    UncheckedView unchecked() const {
        return UncheckedView{nullptr, 0};
    }
    ssize_t ndim() const { return 1; }
    ssize_t shape(ssize_t) const { return 0; }
    const ssize_t *shape() const {
        static constexpr ssize_t kZeroShape[2] = {0, 0};
        return kZeroShape;
    }
    buffer_info request() const { return buffer_info{}; }
    size_t size() const { return 0; }
    explicit operator bool() const { return false; }
    static array_t ensure(const object &) { return array_t{}; }
};

} // namespace pybind11

namespace py = pybind11;

namespace deepinfer::cuda::utils {
inline void cuda_copy_async(void *, void *, size_t, uint64_t) {}
} // namespace deepinfer::cuda::utils
"""

_V4_ZOS_HARNESS_CPP = r"""
#include <cstdint>
#include <functional>
#include <iostream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "engine/input_metadata/block_load_plan.hpp"
#include "engine/input_metadata/prepare_tensor_input.hpp"
#include "engine/scheduler.hpp"
#include "engine/zos.hpp"
#include "tensor_boundary_utils.hpp"

static void expect_fail_closed(const std::string &label, const std::function<void()> &fn) {
    bool threw = false;
    std::string msg;
    try {
        fn();
    } catch (const std::runtime_error &e) {
        threw = true;
        msg = e.what();
    }
    if (!threw) {
        std::cerr << "EXPECTED FAIL_CLOSED exception for " << label << " but succeeded\n";
        std::exit(1);
    }
    if (msg.find("FAIL_CLOSED") == std::string::npos) {
        std::cerr << "EXPECTED FAIL_CLOSED prefix for " << label << ", got: " << msg << "\n";
        std::exit(1);
    }
}

static py::object make_sampling_params() {
    py::object sp(false);
    sp.float_attrs_["temperature"] = 0.0f;
    sp.float_attrs_["top_p"] = 1.0f;
    sp.int_attrs_["top_k"] = -1;
    sp.int_attrs_["seq_seed"] = 1;
    sp.int_attrs_["top_logprobs"] = 0;
    sp.bool_attrs_["prompt_logprobs"] = false;
    sp.int_attrs_["first_n_token_no_eos"] = 0;
    sp.int_attrs_["eos_id"] = 2;
    sp.bool_attrs_["ignore_eos"] = false;
    sp.int_attrs_["max_tokens"] = 16;
    return sp;
}

static std::unique_ptr<SequenceMetadata> make_seq_meta(int64_t seq_id, bool is_prompt, SequenceData *seq_data,
    SequenceData *compressed_seq_data, std::vector<int> block_table, int seqlen_q, int seqlen_k, int state_id = 0,
    std::vector<int> draft_tokens = {}, std::string request_id = "req") {
    // SequenceMetadata ctor dereferences seq_data when is_prompt=true; construct with is_prompt=false then set is_prompt.
    auto meta = std::make_unique<SequenceMetadata>(std::move(request_id), seq_id, /*is_prompt=*/false, seq_data, compressed_seq_data,
        py::none(), make_sampling_params(), std::move(block_table), seqlen_q, seqlen_k, /*last_output_token=*/0, std::vector<int>{},
        std::move(draft_tokens), /*mtp_info_write_slot=*/0, state_id);
    meta->is_prompt = is_prompt;
    return meta;
}

int main() {
    // 1. Direct contract checks for checked_block_table_at and checked_add_i32.
    {
        std::vector<int> bt = {10, 20, 30};
        if (checked_block_table_at(bt, 0) != 10 || checked_block_table_at(bt, 2) != 30) {
            std::cerr << "checked_block_table_at positive check failed\n";
            return 1;
        }
        expect_fail_closed("checked_block_table_at(-1)", [&] { (void)checked_block_table_at(bt, -1); });
        expect_fail_closed("checked_block_table_at(size)", [&] { (void)checked_block_table_at(bt, 3); });
        expect_fail_closed("checked_block_table_at(empty)", [] {
            std::vector<int> empty_bt;
            (void)checked_block_table_at(empty_bt, 0);
        });

        constexpr int32_t kI32Max = std::numeric_limits<int32_t>::max();
        constexpr int32_t kI32Min = std::numeric_limits<int32_t>::min();
        if (checked_add_i32(100, 200) != 300 || checked_add_i32(kI32Max, 0) != kI32Max) {
            std::cerr << "checked_add_i32 positive check failed\n";
            return 1;
        }
        expect_fail_closed("checked_add_i32(INT32_MAX, 1)", [] { (void)checked_add_i32(kI32Max, 1); });
        expect_fail_closed("checked_add_i32(INT32_MIN, -1)", [] { (void)checked_add_i32(kI32Min, -1); });
    }

    // 2. BlockLoadPlanBuilder: source_block_size <= 0, short block_table, INT32_MAX overflow, and positive build().
    {
        expect_fail_closed("BlockLoadPlanBuilder(0)", [] { BlockLoadPlanBuilder b(0); (void)b; });
        expect_fail_closed("BlockLoadPlanBuilder(-4)", [] { BlockLoadPlanBuilder b(-4); (void)b; });

        expect_fail_closed("BlockLoadPlanBuilder::append_paged_range short block_table", [] {
            BlockLoadPlanBuilder b(4);
            std::vector<int> short_bt = {7};
            b.append_paged_range(short_bt, 0, 5);
        });

        // total_k_ near INT32_MAX must fail closed without signed integer overflow (UBSan-clean).
        expect_fail_closed("BlockLoadPlanBuilder total_k_ overflow near INT32_MAX", [] {
            BlockLoadPlanBuilder b(1 << 20);
            b.append_zero_fill(std::numeric_limits<int32_t>::max() - 10);
            b.append_ring_range(/*src_block_id=*/0, /*token_begin=*/0, /*token_end=*/11);
        });

        // Positive build() test using ContiguousCpuSpan<int32_t>.
        BlockLoadPlanBuilder ok_builder(4);
        ok_builder.append_zero_fill(2);
        std::vector<int> bt = {11, 22};
        ok_builder.append_paged_range(bt, 0, 6);
        auto plan = ok_builder.build();
        if (plan.total_k != 8 || plan.segments.sizes() != std::vector<int64_t>{3, 4}) {
            std::cerr << "BlockLoadPlanBuilder positive build() mismatch\n";
            return 1;
        }
        auto span = ContiguousCpuSpan<const int32_t>::from_tensor(plan.segments);
        // Row 0: zero-fill [-1, 0, 2, 0]
        // Row 1: block 11  [11, 0, 4, 2]
        // Row 2: block 22  [22, 0, 2, 6]
        if (span[0] != -1 || span[2] != 2 || span[3] != 0 ||
            span[4] != 11 || span[6] != 4 || span[7] != 2 ||
            span[8] != 22 || span[10] != 2 || span[11] != 6) {
            std::cerr << "BlockLoadPlanBuilder positive segment contents mismatch\n";
            return 1;
        }
    }

    // 3. prepare_tensor_input_v4.cpp: OOB block_table, swa_block_size==0, block_size==0, nullptr seq/seq_data, state_id<0, positive flows.
    {
        SequenceData sd({10, 11, 12, 13, 14, 15, 16, 17});
        SequenceData csd({1, 2, 3, 4, 5, 6, 7, 8});

        auto make_valid_prompt_args = [&](SequenceMetadata *meta) {
            PrepareArgs args;
            args.seq_metadata_list = {meta};
            args.block_size = 4;
            args.swa_block_size = 4;
            args.window_size = 4;
            args.is_prompt = true;
            args.dense_compress_ratios = {2};
            args.sparse_compress_ratios = {2};
            return args;
        };

        // 3a. Prompt with short block_table (needs 2 blocks for 4 compressed tokens at compressed_block_size=2, only 1 provided).
        {
            auto short_bt_seq = make_seq_meta(1, true, &sd, &csd, /*block_table=*/{5}, /*seqlen_q=*/8, /*seqlen_k=*/8, /*state_id=*/0);
            auto args = make_valid_prompt_args(short_bt_seq.get());
            expect_fail_closed("prepare_prompt_v4 short block_table OOB", [&] { (void)prepare_prompt_v4(args); });
        }

        // 3b. Decode with short block_table (needs block index 1 for orig_pos=7 -> compressed_idx=3 -> block 1, only 1 block provided).
        {
            auto short_bt_dec = make_seq_meta(2, false, &sd, &csd, /*block_table=*/{5}, /*seqlen_q=*/1, /*seqlen_k=*/8, /*state_id=*/0);
            PrepareArgs args;
            args.seq_metadata_list = {short_bt_dec.get()};
            args.block_size = 4;
            args.max_num_blocks = 4;
            args.swa_block_size = 4;
            args.window_size = 4;
            args.is_prompt = false;
            args.dense_compress_ratios = {2};
            args.sparse_compress_ratios = {2};
            expect_fail_closed("prepare_decode_v4 short block_table OOB", [&] { (void)prepare_decode_v4(args); });
        }

        // 3c. swa_block_size == 0 (division/modulo by zero guard).
        {
            auto seq = make_seq_meta(3, true, &sd, &csd, {5, 6}, 8, 8, 0);
            auto args = make_valid_prompt_args(seq.get());
            args.swa_block_size = 0;
            expect_fail_closed("prepare_prompt_v4 swa_block_size == 0", [&] { (void)prepare_prompt_v4(args); });

            auto dec_seq = make_seq_meta(4, false, &sd, &csd, {5, 6}, 1, 8, 0);
            PrepareArgs dec_args;
            dec_args.seq_metadata_list = {dec_seq.get()};
            dec_args.block_size = 4;
            dec_args.max_num_blocks = 4;
            dec_args.swa_block_size = 0;
            dec_args.window_size = 4;
            dec_args.is_prompt = false;
            dec_args.dense_compress_ratios = {2};
            expect_fail_closed("prepare_decode_v4 swa_block_size == 0", [&] { (void)prepare_decode_v4(dec_args); });
        }

        // 3d. block_size == 0 (compressed_block_size == 0 guard).
        {
            auto seq = make_seq_meta(5, true, &sd, &csd, {5, 6}, 8, 8, 0);
            auto args = make_valid_prompt_args(seq.get());
            args.block_size = 0;
            expect_fail_closed("prepare_prompt_v4 block_size == 0", [&] { (void)prepare_prompt_v4(args); });
        }

        // 3e. seq_metadata_list containing nullptr, seq_data == nullptr, state_id < 0, seqlen_k < seqlen_q.
        {
            auto seq = make_seq_meta(6, true, &sd, &csd, {5, 6}, 8, 8, 0);
            auto args = make_valid_prompt_args(seq.get());
            args.seq_metadata_list = {nullptr};
            expect_fail_closed("prepare_prompt_v4 seq_metadata_list nullptr", [&] { (void)prepare_prompt_v4(args); });

            auto null_sd_seq = make_seq_meta(7, true, nullptr, &csd, {5, 6}, 8, 8, 0);
            auto args_null_sd = make_valid_prompt_args(null_sd_seq.get());
            expect_fail_closed("prepare_prompt_v4 seq_data == nullptr", [&] { (void)prepare_prompt_v4(args_null_sd); });

            auto neg_state_seq = make_seq_meta(8, true, &sd, &csd, {5, 6}, 8, 8, /*state_id=*/-1);
            auto args_neg_state = make_valid_prompt_args(neg_state_seq.get());
            expect_fail_closed("prepare_prompt_v4 state_id < 0", [&] { (void)prepare_prompt_v4(args_neg_state); });

            auto bad_len_seq = make_seq_meta(9, true, &sd, &csd, {5, 6}, /*seqlen_q=*/8, /*seqlen_k=*/4, 0);
            auto args_bad_len = make_valid_prompt_args(bad_len_seq.get());
            expect_fail_closed("prepare_prompt_v4 seqlen_k < seqlen_q", [&] { (void)prepare_prompt_v4(args_bad_len); });
        }

        // 3f. Positive prepare_prompt_v4 and prepare_decode_v4.
        {
            auto seq = make_seq_meta(10, true, &sd, &csd, {5, 6}, 8, 8, /*state_id=*/1);
            auto args = make_valid_prompt_args(seq.get());
            py::dict out = prepare_prompt_v4(args);
            auto slot_ca = out["slot_mapping_store_ca"].cast<py::dict>()["2"].cast<torch::Tensor>();
            auto slot_ca_span = ContiguousCpuSpan<const int32_t>::from_tensor(slot_ca);
            // compressed_block_size = 4/2 = 2; block_table = {5, 6} -> slots [10, 11, 12, 13]
            if (slot_ca_span.size() != 4 || slot_ca_span[0] != 10 || slot_ca_span[1] != 11 ||
                slot_ca_span[2] != 12 || slot_ca_span[3] != 13) {
                std::cerr << "prepare_prompt_v4 positive slot_mapping_store_ca mismatch\n";
                return 1;
            }

            auto dec_seq = make_seq_meta(11, false, &sd, &csd, {5, 6}, 1, 8, /*state_id=*/1);
            PrepareArgs dec_args;
            dec_args.seq_metadata_list = {dec_seq.get()};
            dec_args.block_size = 4;
            dec_args.max_num_blocks = 4;
            dec_args.swa_block_size = 4;
            dec_args.window_size = 4;
            dec_args.is_prompt = false;
            dec_args.dense_compress_ratios = {2};
            dec_args.sparse_compress_ratios = {2};
            py::dict dec_out = prepare_decode_v4(dec_args);
            auto dec_slot_ca = dec_out["slot_mapping_store_ca"].cast<py::dict>()["2"].cast<torch::Tensor>();
            auto dec_slot_ca_span = ContiguousCpuSpan<const int32_t>::from_tensor(dec_slot_ca);
            // orig_pos=7 -> (7+1)%2==0 -> compressed_idx=3 -> block_table[1]=6 -> 6*2 + 1 = 13
            if (dec_slot_ca_span.size() != 1 || dec_slot_ca_span[0] != 13) {
                std::cerr << "prepare_decode_v4 positive slot_mapping_store_ca mismatch\n";
                return 1;
            }
        }
    }

    // 4. zos.cpp: nullptr SequenceMetadata*, nullptr seq_data, nullptr compressed_seq_data, non-contiguous tensor, and positive flows.
    {
        SequenceData sd({100, 101, 102, 103});
        SequenceData csd({10, 11, 12, 13});
        auto valid_seq = make_seq_meta(42, false, &sd, &csd, {3, 4}, /*seqlen_q=*/2, /*seqlen_k=*/5, /*state_id=*/1,
            /*draft_tokens=*/{201});

        // 4a. prepare_zos_inputs rejects nullptr in seq_metadata_list and prev_seq_metadata_list.
        expect_fail_closed("prepare_zos_inputs nullptr in seq_metadata_list", [&] {
            (void)deepinfer::engine::prepare_zos_inputs({nullptr}, {valid_seq.get()}, 1, 1);
        });
        expect_fail_closed("prepare_zos_inputs nullptr in prev_seq_metadata_list", [&] {
            (void)deepinfer::engine::prepare_zos_inputs({valid_seq.get()}, {nullptr}, 1, 1);
        });

        // 4b. prepare_decode_zos_inputs rejects nullptr seq, nullptr seq_data, nullptr compressed_seq_data (no overlap & overlap).
        auto make_zos_args = [&](std::vector<SequenceMetadata *> list, int max_ngram_size = 2) {
            PrepareArgs args;
            args.seq_metadata_list = std::move(list);
            args.block_size = 4;
            args.max_num_blocks = 4;
            args.max_ngram_size = max_ngram_size;
            args.engram_compressed_pad_token = -1;
            args.image_sentinel = -99;
            return args;
        };

        expect_fail_closed("prepare_decode_zos_inputs nullptr seq", [&] {
            auto args = make_zos_args({nullptr}, 0);
            (void)deepinfer::engine::prepare_decode_zos_inputs(args, std::nullopt, true, 2, 1);
        });

        {
            auto null_sd = make_seq_meta(43, false, nullptr, &csd, {3, 4}, 2, 5, 1, {201});
            auto args = make_zos_args({null_sd.get()}, 0);
            expect_fail_closed("prepare_decode_zos_inputs seq_data == nullptr (no overlap)", [&] {
                (void)deepinfer::engine::prepare_decode_zos_inputs(args, std::nullopt, true, 2, 1);
            });
            auto remap_fresh = torch::full({1}, -1, torch::TensorOptions(torch::kInt32));
            expect_fail_closed("prepare_decode_zos_inputs seq_data == nullptr (overlap fresh)", [&] {
                (void)deepinfer::engine::prepare_decode_zos_inputs(args, remap_fresh, false, 2, 1);
            });
        }

        {
            auto null_csd = make_seq_meta(44, false, &sd, nullptr, {3, 4}, 2, 5, 1, {201});
            auto args = make_zos_args({null_csd.get()}, /*max_ngram_size=*/2);
            expect_fail_closed("prepare_decode_zos_inputs compressed_seq_data == nullptr (no overlap)", [&] {
                (void)deepinfer::engine::prepare_decode_zos_inputs(args, std::nullopt, true, 2, 1);
            });
            auto remap_fresh = torch::full({1}, -1, torch::TensorOptions(torch::kInt32));
            expect_fail_closed("prepare_decode_zos_inputs compressed_seq_data == nullptr (overlap)", [&] {
                (void)deepinfer::engine::prepare_decode_zos_inputs(args, remap_fresh, false, 2, 1);
            });
        }

        // 4c. update_metadata_for_sampling_zos rejects nullptr metadata, nullptr scheduled_seq, and non-contiguous tensor.
        {
            SequenceInit init;
            init.request.seq_id = 42;
            init.generation.params = make_sampling_params();
            init.cache.num_tokens = 3;
            auto host_seq = std::make_shared<Sequence>(std::move(init));
            std::vector<int> empty_ints;
            SchedulerOutputs so(std::vector<SequencePtr>{host_seq}, /*prompt_run=*/false, /*num_batched_tokens=*/2,
                std::vector<SequencePtr>{}, std::vector<SequencePtr>{}, std::vector<int>{2}, /*mtp_dummy_cnt=*/0, empty_ints,
                empty_ints, empty_ints);
            auto seqlens_q = torch::full({1}, 2, torch::TensorOptions(torch::kInt32));
            auto remap = torch::full({1}, 0, torch::TensorOptions(torch::kInt32));

            expect_fail_closed("update_metadata_for_sampling_zos nullptr metadata", [&] {
                deepinfer::engine::update_metadata_for_sampling_zos(so, {nullptr}, seqlens_q, remap, 1);
            });

            SchedulerOutputs so_null_seq(std::vector<SequencePtr>{nullptr}, /*prompt_run=*/false, /*num_batched_tokens=*/2,
                std::vector<SequencePtr>{}, std::vector<SequencePtr>{}, std::vector<int>{2}, /*mtp_dummy_cnt=*/0, empty_ints,
                empty_ints, empty_ints);
            expect_fail_closed("update_metadata_for_sampling_zos nullptr scheduled_seq", [&] {
                deepinfer::engine::update_metadata_for_sampling_zos(so_null_seq, {valid_seq.get()}, seqlens_q, remap, 1);
            });

            auto non_contig = torch::Tensor::make({1}, torch::kInt32, torch::kCPU, /*contiguous=*/false);
            expect_fail_closed("update_metadata_for_sampling_zos non-contiguous seqlens_q", [&] {
                deepinfer::engine::update_metadata_for_sampling_zos(so, {valid_seq.get()}, non_contig, remap, 1);
            });

            // Positive update_metadata_for_sampling_zos.
            deepinfer::engine::update_metadata_for_sampling_zos(so, {valid_seq.get()}, seqlens_q, remap, 1);
            if (valid_seq->seqlen_q != 2 || valid_seq->seqlen_k != 5) {
                std::cerr << "update_metadata_for_sampling_zos positive update mismatch\n";
                return 1;
            }
        }

        // 4d. Positive prepare_zos_inputs and prepare_decode_zos_inputs (both no-overlap and overlap with ngram).
        {
            auto [remap_opt, sq_opt, sk_opt, has_overlap] =
                deepinfer::engine::prepare_zos_inputs({valid_seq.get()}, {valid_seq.get()}, 2, 1);
            if (!has_overlap || !remap_opt.has_value() || !sq_opt.has_value() || !sk_opt.has_value()) {
                std::cerr << "prepare_zos_inputs positive overlap failed\n";
                return 1;
            }
            auto remap_span = ContiguousCpuSpan<const int32_t>::from_tensor(*remap_opt);
            if (remap_span[0] != 0 || remap_span[1] != -1) {
                std::cerr << "prepare_zos_inputs positive remap mismatch\n";
                return 1;
            }

            auto args = make_zos_args({valid_seq.get()}, /*max_ngram_size=*/2);
            auto dec_no_overlap = deepinfer::engine::prepare_decode_zos_inputs(args, std::nullopt, true, 2, 1);
            auto input_ids_opt = std::get<7>(dec_no_overlap);
            if (!input_ids_opt.has_value()) {
                std::cerr << "prepare_decode_zos_inputs positive no-overlap missing input_ids\n";
                return 1;
            }
            auto in_span = ContiguousCpuSpan<const int32_t>::from_tensor(*input_ids_opt);
            if (in_span.size() != 2 || in_span[0] != 103 || in_span[1] != 201) {
                std::cerr << "prepare_decode_zos_inputs positive no-overlap input_ids mismatch\n";
                return 1;
            }

            auto remap_fresh = torch::full({1}, -1, torch::TensorOptions(torch::kInt32));
            auto dec_overlap = deepinfer::engine::prepare_decode_zos_inputs(args, remap_fresh, false, 2, 1);
            auto fresh_opt = std::get<8>(dec_overlap);
            if (!fresh_opt.has_value()) {
                std::cerr << "prepare_decode_zos_inputs positive overlap missing fresh_input_ids\n";
                return 1;
            }
            auto fresh_span = ContiguousCpuSpan<const int32_t>::from_tensor(*fresh_opt);
            if (fresh_span.size() != 2 || fresh_span[0] != 103 || fresh_span[1] != 201) {
                std::cerr << "prepare_decode_zos_inputs positive overlap fresh_input_ids mismatch\n";
                return 1;
            }
        }
    }

    return 0;
}
"""


def test_prepare_v4_zos_and_block_load_plan_boundaries(tmp_path: Path) -> None:
    """Compila e executa `prepare_tensor_input_v4.cpp`, `zos.cpp` e `block_load_plan.cpp` com ASan+UBSan.

    Valida fail-closed contra:
    - `block_table` curto (OOB) via `checked_block_table_at`;
    - `swa_block_size == 0` e `block_size == 0` (divisão/módulo por zero);
    - `seq_metadata_list` com `nullptr`, `seq_data == nullptr` e `compressed_seq_data == nullptr`;
    - overflow `int32_t` em `BlockLoadPlanBuilder::total_k_` próximo de `INT32_MAX` via `checked_add_i32`;
    - escrita segura via `ContiguousCpuSpan<int32_t>` nos três módulos.
    """
    compiler = _find_cxx_compiler()
    stub_inc = tmp_path / "stubs"
    (stub_inc / "torch" / "csrc" / "distributed" / "c10d").mkdir(parents=True)
    (stub_inc / "pybind11").mkdir(parents=True)

    (stub_inc / "torch" / "extension.h").write_text(_V4_ZOS_TORCH_EXTENSION_H, encoding="utf-8")
    (stub_inc / "torch" / "torch.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")
    (stub_inc / "torch" / "types.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")
    (stub_inc / "torch" / "csrc" / "distributed" / "c10d" / "ProcessGroup.hpp").write_text(
        "#pragma once\n#include <torch/extension.h>\n",
        encoding="utf-8",
    )
    (stub_inc / "pybind11" / "pybind11.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")
    (stub_inc / "pybind11" / "numpy.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")

    harness = tmp_path / "v4_zos_block_load_plan_harness.cpp"
    harness.write_text(_V4_ZOS_HARNESS_CPP, encoding="utf-8")
    binary = tmp_path / "v4_zos_block_load_plan_harness"

    cmd = [
        compiler,
        "-std=c++20",
        "-O1",
        "-g",
        "-fno-omit-frame-pointer",
        "-fsanitize=address,undefined",
        "-Wall",
        "-Wextra",
        "-Wno-unused-parameter",
        "-I",
        str(stub_inc),
        "-I",
        str(_CSRC_DIR),
        "-I",
        str(_CSRC_DIR / "engine"),
        "-I",
        str(_CSRC_DIR / "engine" / "input_metadata"),
        str(_CSRC_DIR / "engine" / "input_metadata" / "block_load_plan.cpp"),
        str(_CSRC_DIR / "engine" / "input_metadata" / "prepare_tensor_input_base.cpp"),
        str(_CSRC_DIR / "engine" / "input_metadata" / "prepare_tensor_input_v4.cpp"),
        str(_CSRC_DIR / "engine" / "zos.cpp"),
        str(harness),
        "-o",
        str(binary),
    ]
    res_compile = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res_compile.returncode == 0, f"Falha ao compilar prepare_tensor_input_v4/zos/block_load_plan:\n{res_compile.stderr}"

    res_run = subprocess.run([str(binary)], capture_output=True, text=True, check=False)
    assert res_run.returncode == 0, (
        f"Harness prepare_v4/zos/block_load_plan (ASan+UBSan) falhou:\nSTDOUT:\n{res_run.stdout}\nSTDERR:\n{res_run.stderr}"
    )


_BLOCK_MANAGER_EXCEPTION_SAFETY_HARNESS_CPP = r"""
#include <cerrno>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <sys/time.h>
#include <thread>
#include <type_traits>
#include <utility>

#include <torch/extension.h>

namespace py = pybind11;

#include "engine/block_manager.hpp"

static_assert(
    noexcept(std::declval<BlockManager &>().unlock_nothrow()),
    "BlockManager::unlock_nothrow() deve ser noexcept");
static_assert(
    std::is_nothrow_destructible_v<BlockManagerMutexAcquire>,
    "~BlockManagerMutexAcquire() deve ser noexcept");

int main() {
    auto block_manager = std::make_shared<BlockManager>(8);
    auto state_manager = std::make_shared<BlockManager>(4);
    std::shared_ptr<BlockManager> null_manager;

    // 1. Caminho positivo: aquisicao e liberacao normal (com e sem state_manager).
    {
        BlockManagerMutexAcquire guard(block_manager, state_manager);
        (void)guard;
    }
    if (block_manager->unlock_nothrow() != EPERM || state_manager->unlock_nothrow() != EPERM) {
        std::cerr << "Esperava ambos os mutexes liberados apos saida normal de escopo\n";
        return 1;
    }
    {
        BlockManagerMutexAcquire guard_no_state(block_manager, null_manager);
        (void)guard_no_state;
    }
    if (block_manager->unlock_nothrow() != EPERM) {
        std::cerr << "Esperava block_manager liberado quando state_manager e nulo\n";
        return 1;
    }

    // 2. Rollback quando o 2o lock (block_manager->lock()) falha com excecao:
    //    Com PTHREAD_ERRORCHECK_MUTEX_INITIALIZER_NP, manter block_manager travado na mesma thread
    //    faz block_manager->lock() retornar EDEADLK e lancar std::runtime_error imediatamente.
    //    state_manager DEVE ser liberado no catch (...) sem vazar o lock nem causar deadlock.
    block_manager->lock();
    bool second_lock_threw = false;
    try {
        BlockManagerMutexAcquire guard(block_manager, state_manager);
        (void)guard;
    } catch (const std::runtime_error &) {
        second_lock_threw = true;
    }
    if (!second_lock_threw) {
        std::cerr << "Esperava std::runtime_error ao falhar o 2o lock (block_manager->lock())\n";
        block_manager->unlock_nothrow();
        return 1;
    }

    // Verifica que state_manager nao ficou travado (mesma thread e outra thread conseguem adquirir).
    if (state_manager->unlock_nothrow() != EPERM) {
        std::cerr << "Vazamento de lock: state_manager permaneceu travado apos falha em block_manager->lock()\n";
        block_manager->unlock_nothrow();
        return 1;
    }
    bool peer_acquired_state = false;
    std::thread peer([&]() {
        state_manager->lock();
        peer_acquired_state = true;
        state_manager->unlock();
    });
    peer.join();
    if (!peer_acquired_state) {
        std::cerr << "Thread auxiliar nao conseguiu adquirir state_manager apos rollback\n";
        block_manager->unlock_nothrow();
        return 1;
    }
    block_manager->unlock();

    // 3. Rollback quando block_manager e nulo: state_manager deve ser liberado sem vazamento.
    bool null_bm_threw = false;
    try {
        BlockManagerMutexAcquire guard(null_manager, state_manager);
        (void)guard;
    } catch (const std::runtime_error &) {
        null_bm_threw = true;
    }
    if (!null_bm_threw || state_manager->unlock_nothrow() != EPERM) {
        std::cerr << "Esperava excecao e liberacao de state_manager quando block_manager e nulo\n";
        return 1;
    }

    // 4. Destrutor noexcept quando pthread_mutex_unlock retorna erro (EPERM):
    //    Desbloquear manualmente antes do fim do escopo forca pthread_mutex_unlock a retornar EPERM
    //    no destrutor. Antes da correcao isso disparava TORCH_CHECK -> std::terminate().
    {
        BlockManagerMutexAcquire guard(block_manager, state_manager);
        block_manager->unlock();
        state_manager->unlock();
    }

    // Confirma que ambos os mutexes permanecem utilizaveis apos o destrutor noexcept registrar o erro.
    {
        BlockManagerMutexAcquire guard_after(block_manager, state_manager);
        (void)guard_after;
    }

    return 0;
}
"""


def test_block_manager_mutex_acquire_exception_safety(tmp_path: Path) -> None:
    """Compila `lockable.hpp` e `block_manager.hpp` reais com ASan/UBSan e valida exception safety.

    Valida rollback de `state_manager` quando o 2o lock (`block_manager->lock()`) falha com excecao,
    destrutor `~BlockManagerMutexAcquire() noexcept` sob erro de `pthread_mutex_unlock` (`EPERM`)
    sem `std::terminate()`, e remocao de `abort()` em `Lockable::lock_()`.
    """
    compiler = _find_cxx_compiler()
    stub_inc = tmp_path / "stubs"
    (stub_inc / "torch").mkdir(parents=True)
    (stub_inc / "pybind11").mkdir(parents=True)

    (stub_inc / "torch" / "extension.h").write_text(_ENGINE_TORCH_EXTENSION_H, encoding="utf-8")
    (stub_inc / "pybind11" / "pybind11.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")
    (stub_inc / "pybind11" / "numpy.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")

    harness = tmp_path / "block_manager_exception_safety_harness.cpp"
    harness.write_text(_BLOCK_MANAGER_EXCEPTION_SAFETY_HARNESS_CPP, encoding="utf-8")
    binary = tmp_path / "block_manager_exception_safety_harness"

    cmd = [
        compiler,
        "-std=c++20",
        "-O1",
        "-g",
        "-fsanitize=address,undefined",
        "-fno-omit-frame-pointer",
        "-Wall",
        "-Wextra",
        "-Wno-unused-parameter",
        "-pthread",
        "-I",
        str(stub_inc),
        "-I",
        str(_CSRC_DIR),
        str(harness),
        "-o",
        str(binary),
    ]
    res_compile = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res_compile.returncode == 0, f"Falha ao compilar lockable.hpp/block_manager.hpp com ASan/UBSan:\n{res_compile.stderr}"

    res_run = subprocess.run([str(binary)], capture_output=True, text=True, check=False)
    assert res_run.returncode == 0, f"Harness BlockManagerMutexAcquire falhou:\nSTDOUT:\n{res_run.stdout}\nSTDERR:\n{res_run.stderr}"
    assert "BlockManagerMutexAcquire destructor failed to unlock block_manager" in res_run.stderr
    assert "BlockManagerMutexAcquire destructor failed to unlock state_manager" in res_run.stderr

    lockable_src = (_CSRC_DIR / "utils" / "lockable.hpp").read_text(encoding="utf-8")
    assert "abort()" not in lockable_src
    assert "TORCH_CHECK(clock_gettime(" in lockable_src
    assert "int unlock_nothrow_() noexcept" in lockable_src
