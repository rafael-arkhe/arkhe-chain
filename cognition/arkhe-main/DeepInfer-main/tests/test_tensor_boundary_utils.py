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
- `SchedulerOutputs` (`csrc/engine/scheduler.hpp` + `csrc/engine/pybind_scheduler.cpp`) retém
  snapshots imutáveis via `std::shared_ptr<const std::vector<int>>` em `py::capsule` com views
  `py::array_t<int>` read-only zero-copy que sobrevivem sob ASAN após `del SchedulerOutputs` e após
  `clear()`/destruição do `Scheduler`;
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
- `csrc/utils/lockable.hpp` e `csrc/engine/block_manager.hpp` (`Lockable`, `BlockManager` e
  `BlockManagerMutexAcquire`) migram para `std::timed_mutex` (`try_lock_for(20s)`) +
  `std::unique_lock<std::timed_mutex>`, garantindo rollback RAII em exceção no construtor,
  destrutor `noexcept`, rejeição fail-closed com GIL retido e remoção de `pthread_mutex_t`/
  `clock_gettime`/`abort()`;
- `prepare_tensor_input_v4.cpp` (`prepare_prompt_v4` e `prepare_decode_v4`) rejeita fail-closed
  `p_seq == nullptr`, `block_table` fora dos limites (prompt e decode), `swa_block_size <= 0`,
  `state_id < 0`, `window_size < 0`, `block_size <= 0` e `seq_data == nullptr` no modo YoCo;
- `prepare_tensor_input_base.cpp`, `process_output.hpp`, `sequence.hpp` e `pybind_sequence.cpp`
  rejeitam fail-closed `p_seq == nullptr`, `seq_data == nullptr`, `compressed_seq_data == nullptr`
  (quando `max_ngram_size > 0`), `seqlen_q < 0`, overflow `int32_t` em `total_q`,
  `SequenceData::get_last_token_id()` em vetor vazio, `Sequence::get_num_blocks()` com
  `block_size <= 0`, `update_prompt_logprobs()` com `seq_metadata == nullptr` e
  `encode_compressed` com `n == 0`, tabela vazia, `table.shape(0) < 0` ou `table.shape(0) > INT32_MAX`;
- `csrc/engine/flops_estimator.hpp` (`FlopsEstimator`) valida fail-closed `n_layer >= 0`,
  `0 <= n_prefill_layer <= n_layer`, comprimento `>= n_layer` nos 12 vetores por camada,
  `ratio > 0` sempre que `packed`/`local_index`/`add_pairs`/`kproj_coefs` forem usados e
  `index_candidate_block_size[i] > 0` quando `index_candidate_blocks[i] > 0`, sob ASAN/UBSAN.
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
#include <sys/time.h>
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
inline int g_py_gil_held = 0;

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

inline int PyGILState_Check() { return ::deepinfer_engine_stub::g_py_gil_held; }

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

enum class return_value_policy { reference, reference_internal };

struct buffer_info {
    void *ptr = nullptr;
    ssize_t itemsize = 0;
    std::string format;
    ssize_t size = 0;
    ssize_t ndim = 0;
    std::vector<ssize_t> shape;
    std::vector<ssize_t> strides;
    bool readonly = false;

    buffer_info() = default;
    template <typename T>
    buffer_info(T *p, size_t n, bool ro = false)
        : ptr(const_cast<std::remove_const_t<T> *>(p)),
          itemsize(sizeof(T)),
          size(static_cast<ssize_t>(n)),
          ndim(1),
          shape{static_cast<ssize_t>(n)},
          strides{static_cast<ssize_t>(sizeof(T))},
          readonly(ro) {}
    buffer_info(const void *p, ssize_t item_sz, std::string fmt, ssize_t dims, std::vector<ssize_t> sh, std::vector<ssize_t> st,
        bool ro = true)
        : ptr(const_cast<void *>(p)),
          itemsize(item_sz),
          format(std::move(fmt)),
          ndim(dims),
          shape(std::move(sh)),
          strides(std::move(st)),
          readonly(ro) {
        ssize_t total = shape.empty() ? 0 : 1;
        for (ssize_t d : shape) total *= d;
        size = total;
    }
};

template <typename T>
struct format_descriptor {
    static std::string format() { return "i"; }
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

struct str : object {
    str() : object(false) {}
    explicit str(const char *) : object(false) {}
    explicit str(const std::string &) : object(false) {}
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
    explicit array_t(std::initializer_list<ssize_t> shape)
        : object(false),
          shape_(shape),
          strides_(default_c_strides(shape_)),
          valid_(true) {
        ssize_t total = shape_.empty() ? 0 : 1;
        for (ssize_t d : shape_) {
            total *= d;
        }
        if (total > 0) {
            data_.resize(static_cast<size_t>(total));
        }
    }
    array_t(std::initializer_list<ssize_t> shape, std::initializer_list<ssize_t> strides, const T *ptr, capsule base)
        : object(false),
          shape_(shape),
          strides_(strides),
          valid_(true),
          uses_external_(true),
          external_ptr_(ptr),
          base_(std::move(base)) {}
    array_t(const buffer_info &info, capsule base)
        : object(false),
          shape_(info.shape),
          strides_(info.strides),
          valid_(true),
          uses_external_(true),
          external_ptr_(static_cast<const T *>(info.ptr)),
          readonly_(info.readonly),
          base_(std::move(base)) {}
    explicit array_t(std::vector<ssize_t> shape)
        : object(false),
          shape_(std::move(shape)),
          strides_(default_c_strides(shape_)),
          valid_(true) {}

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
          readonly_(other.readonly_),
          base_(other.base_) {}

    static array_t make_strided(std::vector<T> backing, std::vector<ssize_t> shape, std::vector<ssize_t> strides) {
        array_t out;
        out.data_ = std::move(backing);
        out.shape_ = std::move(shape);
        out.strides_ = std::move(strides);
        out.valid_ = true;
        return out;
    }

    static array_t make_synthetic_shape(std::vector<ssize_t> shape) {
        array_t out;
        out.shape_ = std::move(shape);
        out.strides_ = {static_cast<ssize_t>(sizeof(T))};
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
    T *mutable_data() {
        TORCH_CHECK(!readonly_, "FAIL_CLOSED: cannot obtain mutable_data() on read-only array");
        return uses_external_ ? const_cast<T *>(external_ptr_) : data_.data();
    }
    bool writeable() const { return !readonly_; }
    bool has_capsule_owner() const { return static_cast<bool>(base_.owner_); }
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
        info.readonly = readonly_;
        return info;
    }

    template <ssize_t Dims>
    struct Unchecked {
        const T *ptr;
        std::vector<ssize_t> shape_;
        ssize_t shape(ssize_t d) const { return shape_.at(static_cast<size_t>(d)); }
        const T *data(ssize_t i = 0) const {
            if (i < 0 || shape_.empty() || i >= shape_[0]) {
                throw std::out_of_range("FAIL_CLOSED_TEST: unchecked::data() out of bounds on empty/invalid array");
            }
            return ptr + i;
        }
        T operator()(ssize_t i) const { return ptr[i]; }
        T operator()(ssize_t i, ssize_t j) const { return ptr[i * shape_[1] + j]; }
    };

    template <ssize_t Dims>
    struct MutableUnchecked {
        T *ptr;
        std::vector<ssize_t> shape_;
        ssize_t shape(ssize_t d) const { return shape_.at(static_cast<size_t>(d)); }
        T *mutable_data(ssize_t i = 0) {
            if (i < 0 || shape_.empty() || i >= shape_[0]) {
                throw std::out_of_range("FAIL_CLOSED_TEST: mutable_unchecked::mutable_data() out of bounds on empty/invalid array");
            }
            return ptr + i;
        }
    };

    template <ssize_t Dims>
    Unchecked<Dims> unchecked() const {
        return Unchecked<Dims>{data(), shape_};
    }

    template <ssize_t Dims>
    MutableUnchecked<Dims> mutable_unchecked() {
        return MutableUnchecked<Dims>{mutable_data(), shape_};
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
    bool readonly_ = false;
    capsule base_{};
};

struct kw_only {};

template <typename... Args>
struct init {
    init() = default;
    template <typename Fn>
    explicit init(Fn &&) {}
};
template <typename Fn>
init(Fn &&) -> init<std::decay_t<Fn>>;

template <size_t Nurse, size_t Patient>
struct keep_alive {};

template <typename... Guards>
struct call_guard {};

class module {
public:
    using EncodeCompressedFn = std::function<array_t<int32_t>(
        array_t<int32_t, array::c_style>, array_t<int32_t, array::c_style>, int32_t)>;
    static std::unordered_map<std::string, EncodeCompressedFn> &encode_compressed_fns() {
        static std::unordered_map<std::string, EncodeCompressedFn> reg;
        return reg;
    }

    struct attr_proxy {
        template <typename T>
        attr_proxy &operator=(T &&) {
            return *this;
        }
    };

    attr_proxy attr(const char *) { return {}; }

    template <typename Fn, typename... Args>
    module &def(const char *name, Fn &&fn, Args &&...) {
        if constexpr (std::is_invocable_r_v<array_t<int32_t>, Fn, array_t<int32_t, array::c_style>,
                          array_t<int32_t, array::c_style>, int32_t>) {
            encode_compressed_fns()[name] = EncodeCompressedFn(std::forward<Fn>(fn));
        }
        return *this;
    }
};

template <typename EnumT>
class enum_ {
public:
    enum_(module &, const char *) {}
    enum_ &value(const char *, EnumT) { return *this; }
};

struct arg {
    explicit arg(const char *) {}
    arg &noconvert() { return *this; }
    const arg &noconvert() const { return *this; }
    arg &none(bool) { return *this; }
    const arg &none(bool) const { return *this; }
    template <typename T>
    arg operator=(T &&) const {
        return *this;
    }
};

template <typename T>
struct PropertyRegistry {
    static inline std::unordered_map<std::string, std::function<array_t<int>(const T &)>> int_array_getters;
};

template <typename T, typename... Options>
class class_ {
public:
    class_(module &, const char *) {}

    template <typename... Args>
    class_ &def(Args &&...) {
        return *this;
    }

    template <typename... Args>
    class_ &def_readonly(Args &&...) {
        return *this;
    }

    template <typename... Args>
    class_ &def_readwrite(Args &&...) {
        return *this;
    }

    template <typename... Args>
    class_ &def_property(Args &&...) {
        return *this;
    }

    template <typename Getter, typename... Extra>
    class_ &def_property_readonly(const char *name, Getter &&getter, Extra &&...) {
        if constexpr (std::is_invocable_r_v<array_t<int>, Getter, const T &>) {
            PropertyRegistry<T>::int_array_getters[name] = std::forward<Getter>(getter);
        }
        return *this;
    }
};

} // namespace pybind11

namespace py = pybind11;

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


_PREPARE_V4_TORCH_EXTENSION_H = r"""
#pragma once

#include <algorithm>
#include <any>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <initializer_list>
#include <memory>
#include <optional>
#include <ostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/types.h>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace deepinfer_v4_stub {

template <typename T>
inline void format_check_arg(std::ostringstream &oss, const T &arg) {
    oss << arg;
}

inline void format_check_arg(std::ostringstream &oss, const std::vector<int64_t> &v) {
    oss << "[";
    for (size_t i = 0; i < v.size(); ++i) {
        if (i) oss << ", ";
        oss << v[i];
    }
    oss << "]";
}

template <typename... Args>
inline std::string format_check_msg(Args &&...args) {
    std::ostringstream oss;
    (format_check_arg(oss, std::forward<Args>(args)), ...);
    return oss.str();
}

struct TorchCheckStream {
    bool failed;
    std::ostringstream oss;

    TorchCheckStream(bool cond, const char *expr) : failed(!cond) {
        if (failed) {
            oss << expr << ": ";
        }
    }

    template <typename T>
    TorchCheckStream &operator<<(const T &v) {
        if (failed) {
            oss << v;
        }
        return *this;
    }

    ~TorchCheckStream() noexcept(false) {
        if (failed && std::uncaught_exceptions() == 0) {
            throw std::runtime_error(oss.str());
        }
    }
};

} // namespace deepinfer_v4_stub

#define TORCH_CHECK(cond, ...)                                                                  \
    do {                                                                                        \
        if (!(cond)) {                                                                          \
            throw std::runtime_error(::deepinfer_v4_stub::format_check_msg(__VA_ARGS__));       \
        }                                                                                       \
    } while (0)

#define TORCH_CHECK_EQ(a, b) ::deepinfer_v4_stub::TorchCheckStream((a) == (b), "TORCH_CHECK_EQ(" #a ", " #b ")")
#define TORCH_CHECK_NE(a, b) ::deepinfer_v4_stub::TorchCheckStream((a) != (b), "TORCH_CHECK_NE(" #a ", " #b ")")
#define TORCH_CHECK_GT(a, b) ::deepinfer_v4_stub::TorchCheckStream((a) > (b), "TORCH_CHECK_GT(" #a ", " #b ")")
#define TORCH_CHECK_GE(a, b) ::deepinfer_v4_stub::TorchCheckStream((a) >= (b), "TORCH_CHECK_GE(" #a ", " #b ")")
#define TORCH_CHECK_LT(a, b) ::deepinfer_v4_stub::TorchCheckStream((a) < (b), "TORCH_CHECK_LT(" #a ", " #b ")")
#define TORCH_CHECK_LE(a, b) ::deepinfer_v4_stub::TorchCheckStream((a) <= (b), "TORCH_CHECK_LE(" #a ", " #b ")")

namespace c10 {

enum class DeviceType { CPU, CUDA };

struct Device {
    DeviceType type = DeviceType::CPU;
    Device(DeviceType t = DeviceType::CPU) : type(t) {}
    bool is_cpu() const { return type == DeviceType::CPU; }
    bool is_cuda() const { return type == DeviceType::CUDA; }
};

inline std::ostream &operator<<(std::ostream &os, const Device &d) {
    return os << (d.type == DeviceType::CPU ? "cpu" : "cuda");
}

enum class ScalarType { Bool, Byte, Int, Long, Float, Double };

inline std::ostream &operator<<(std::ostream &os, ScalarType st) {
    switch (st) {
        case ScalarType::Bool: return os << "bool";
        case ScalarType::Byte: return os << "uint8";
        case ScalarType::Int: return os << "int32";
        case ScalarType::Long: return os << "int64";
        case ScalarType::Float: return os << "float32";
        case ScalarType::Double: return os << "float64";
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

inline size_t scalar_itemsize(ScalarType st) {
    switch (st) {
        case ScalarType::Bool: return sizeof(bool);
        case ScalarType::Byte: return sizeof(uint8_t);
        case ScalarType::Int: return sizeof(int32_t);
        case ScalarType::Long: return sizeof(int64_t);
        case ScalarType::Float: return sizeof(float);
        case ScalarType::Double: return sizeof(double);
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
        t.storage_ = std::make_shared<std::vector<uint8_t>>(
            static_cast<size_t>(std::max<int64_t>(t.numel_, 1)) * scalar_itemsize(dtype), 0);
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
    void *data_ptr() const { return storage_ ? storage_->data() : nullptr; }
    template <typename T>
    T *data_ptr() const { return reinterpret_cast<T *>(data_ptr()); }
    template <typename T>
    T *mutable_data_ptr() { return reinterpret_cast<T *>(data_ptr()); }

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
inline constexpr ScalarType kBool = ScalarType::Bool;
inline constexpr ScalarType kInt32 = ScalarType::Int;
inline constexpr ScalarType kInt64 = ScalarType::Long;

inline Tensor empty(const IntArrayRef &sizes, const TensorOptions &opts) {
    return Tensor::make(sizes, opts.dt, opts.dev, true);
}

inline Tensor empty(std::initializer_list<int64_t> sizes, const TensorOptions &opts) {
    return Tensor::make(std::vector<int64_t>(sizes), opts.dt, opts.dev, true);
}

} // namespace torch

namespace pybind11 {

using ssize_t = ::ssize_t;

struct str {
    std::string value;
    str() = default;
    str(const char *s) : value(s ? s : "") {}
    str(std::string s) : value(std::move(s)) {}
    operator const std::string &() const { return value; }
};

struct object {
    bool none_ = true;
    std::any payload_;
    std::unordered_map<std::string, int> int_attrs_;
    std::unordered_map<std::string, bool> bool_attrs_;
    std::unordered_map<std::string, double> double_attrs_;

    object() = default;
    explicit object(bool is_none) : none_(is_none) {}
    template <typename T, typename = std::enable_if_t<!std::is_same_v<std::decay_t<T>, object> && !std::is_same_v<std::decay_t<T>, bool>>>
    object(T &&val) : none_(false), payload_(std::forward<T>(val)) {}

    bool is_none() const { return none_; }

    object attr(const char *name) const {
        object res(false);
        std::string k(name);
        if (auto it = int_attrs_.find(k); it != int_attrs_.end()) res.int_attrs_["__val__"] = it->second;
        if (auto it = bool_attrs_.find(k); it != bool_attrs_.end()) res.bool_attrs_["__val__"] = it->second;
        if (auto it = double_attrs_.find(k); it != double_attrs_.end()) res.double_attrs_["__val__"] = it->second;
        return res;
    }

    template <typename T>
    T cast() const {
        if constexpr (std::is_same_v<T, object>) {
            return *this;
        } else if (payload_.has_value()) {
            return std::any_cast<T>(payload_);
        } else if constexpr (std::is_same_v<T, bool>) {
            auto it = bool_attrs_.find("__val__");
            return it != bool_attrs_.end() ? it->second : false;
        } else if constexpr (std::is_same_v<T, int>) {
            auto it = int_attrs_.find("__val__");
            return it != int_attrs_.end() ? it->second : 0;
        } else if constexpr (std::is_same_v<T, int64_t>) {
            auto it = int_attrs_.find("__val__");
            return it != int_attrs_.end() ? static_cast<int64_t>(it->second) : int64_t{0};
        } else if constexpr (std::is_same_v<T, uint64_t>) {
            auto it = int_attrs_.find("__val__");
            return it != int_attrs_.end() ? static_cast<uint64_t>(it->second) : uint64_t{0};
        } else if constexpr (std::is_same_v<T, double>) {
            auto it = double_attrs_.find("__val__");
            return it != double_attrs_.end() ? it->second : 0.0;
        } else {
            return T{};
        }
    }
};

inline object none() { return object(true); }

struct dict : object {
    std::shared_ptr<std::unordered_map<std::string, object>> map_ =
        std::make_shared<std::unordered_map<std::string, object>>();

    dict() : object(false) {}

    struct EntryProxy {
        std::shared_ptr<std::unordered_map<std::string, object>> map_;
        std::string key_;

        template <typename T>
        EntryProxy &operator=(T &&val) {
            (*map_)[key_] = object(std::forward<T>(val));
            return *this;
        }

        template <typename T>
        T cast() const {
            return map_->at(key_).cast<T>();
        }
    };

    EntryProxy operator[](const char *key) { return EntryProxy{map_, key}; }
    EntryProxy operator[](const str &key) { return EntryProxy{map_, key.value}; }
    EntryProxy operator[](const char *key) const { return EntryProxy{map_, key}; }
    EntryProxy operator[](const str &key) const { return EntryProxy{map_, key.value}; }

    bool contains(const char *key) const { return map_->find(key) != map_->end(); }
};

struct capsule {
    capsule() = default;
    capsule(void *, void (*)(void *)) {}
};

enum class return_value_policy { reference };

struct iterable : object {
    std::vector<object> items;
    auto begin() { return items.begin(); }
    auto end() { return items.end(); }
};

template <typename T>
inline object cast(T *, return_value_policy) {
    return object(false);
}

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
};

template <typename T, int ExtraFlags = 0>
class array_t : public object {
public:
    array_t() = default;
    array_t(std::initializer_list<ssize_t>, std::initializer_list<ssize_t>, T *, capsule) {}
    struct UncheckedView {
        const T *ptr_ = nullptr;
        ssize_t n_ = 0;
        ssize_t shape(ssize_t) const { return n_; }
        const T *data(ssize_t i) const { return ptr_ + i; }
    };
    template <ssize_t Dims>
    UncheckedView unchecked() const { return UncheckedView{nullptr, 0}; }
    explicit operator bool() const { return false; }
    buffer_info request() const { return buffer_info{}; }
    ssize_t size() const { return 0; }
    static array_t ensure(const object &) { return array_t{}; }
};

} // namespace pybind11

namespace py = pybind11;
"""

_PREPARE_V4_HARNESS_CPP = r"""
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

#include "engine/input_metadata/prepare_tensor_input.hpp"

static int g_prompt_base_calls = 0;
static int g_decode_base_calls = 0;

torch::TensorOptions pinned(torch::ScalarType dtype) { return torch::TensorOptions(dtype).pinned_memory(true); }

torch::Tensor get_or_create_tensor(
    const py::dict &dict, bool has_out, const py::str &name, const torch::IntArrayRef &size, const torch::ScalarType &dtype) {
    if (has_out) {
        torch::Tensor ret = dict[name].cast<torch::Tensor>();
        validate_cpu_contiguous_out(ret, size, dtype);
        return ret;
    }
    torch::Tensor ret = torch::empty(size, pinned(dtype));
    dict[name] = ret;
    return ret;
}

BlockLoadPlan make_paged_block_load_plan(const PrepareArgs &args, int compress_ratio) {
    BlockLoadPlanBuilder builder(args.block_size / compress_ratio);
    for (auto p_seq : args.seq_metadata_list) {
        const int32_t num_tokens = p_seq->seqlen_k / compress_ratio;
        if (num_tokens == 0) {
            builder.append_zero_fill(1);
        } else {
            builder.append_paged_range(p_seq->block_table, 0, num_tokens);
        }
    }
    return builder.build();
}

py::dict prepare_prompt_base(const PrepareArgs &) {
    ++g_prompt_base_calls;
    return py::dict();
}

py::dict prepare_decode_base(const PrepareArgs &) {
    ++g_decode_base_calls;
    return py::dict();
}

void fill_decode_context_lens(const PrepareArgs &, py::dict &) {}
void fill_decode_block_tables(const PrepareArgs &, py::dict &, int) {}
void fill_decode_query_indices(const PrepareArgs &, py::dict &) {}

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

static SequenceMetadata make_seq_meta(
    SequenceData *seq_data, bool is_prompt, std::vector<int> block_table, int seqlen_q, int seqlen_k, int state_id) {
    py::object dummy_params(false);
    return SequenceMetadata(
        "req-1", /*seq_id=*/1, is_prompt, seq_data, seq_data, py::none(), dummy_params, std::move(block_table),
        seqlen_q, seqlen_k, /*last_output_token=*/-1, {}, {}, /*mtp_info_write_slot=*/0, state_id);
}

static PrepareArgs make_valid_prompt_args(SequenceMetadata *seq) {
    PrepareArgs args;
    args.seq_metadata_list = {seq};
    args.block_size = 8;
    args.is_prompt = true;
    args.window_size = 4;
    args.swa_block_size = 4;
    args.dense_compress_ratios = {2};
    args.sparse_compress_ratios = {2};
    return args;
}

static PrepareArgs make_valid_decode_args(SequenceMetadata *seq) {
    PrepareArgs args;
    args.seq_metadata_list = {seq};
    args.block_size = 8;
    args.is_prompt = false;
    args.max_num_blocks = 4;
    args.window_size = 4;
    args.swa_block_size = 4;
    args.dense_compress_ratios = {2};
    args.sparse_compress_ratios = {2};
    return args;
}

int main() {
    SequenceData seq_data(std::vector<int>(16, 42));

    // 1. Null p_seq must fail closed BEFORE invoking prepare_prompt_base / prepare_decode_base.
    {
        g_prompt_base_calls = 0;
        g_decode_base_calls = 0;
        PrepareArgs p_args = make_valid_prompt_args(nullptr);
        expect_fail_closed("prepare_prompt_v4 null p_seq", [&] { (void)prepare_prompt_v4(p_args); });
        PrepareArgs d_args = make_valid_decode_args(nullptr);
        expect_fail_closed("prepare_decode_v4 null p_seq", [&] { (void)prepare_decode_v4(d_args); });
        if (g_prompt_base_calls != 0 || g_decode_base_calls != 0) {
            std::cerr << "base prepare was called despite null p_seq!\n";
            return 1;
        }
    }

    // 2. swa_block_size <= 0 must fail closed without SIGFPE in prompt and decode.
    {
        auto p_seq = make_seq_meta(&seq_data, /*is_prompt=*/true, {10, 11}, /*seqlen_q=*/8, /*seqlen_k=*/8, /*state_id=*/2);
        auto d_seq = make_seq_meta(&seq_data, /*is_prompt=*/false, {10, 11}, /*seqlen_q=*/2, /*seqlen_k=*/8, /*state_id=*/2);
        for (int32_t bad_swa : {0, -4}) {
            PrepareArgs p_args = make_valid_prompt_args(&p_seq);
            p_args.swa_block_size = bad_swa;
            expect_fail_closed("prepare_prompt_v4 swa_block_size=" + std::to_string(bad_swa), [&] { (void)prepare_prompt_v4(p_args); });

            PrepareArgs d_args = make_valid_decode_args(&d_seq);
            d_args.swa_block_size = bad_swa;
            expect_fail_closed("prepare_decode_v4 swa_block_size=" + std::to_string(bad_swa), [&] { (void)prepare_decode_v4(d_args); });
        }
    }

    // 3. state_id < 0 must fail closed in prompt and decode.
    {
        auto p_seq = make_seq_meta(&seq_data, /*is_prompt=*/true, {10, 11}, /*seqlen_q=*/8, /*seqlen_k=*/8, /*state_id=*/-1);
        auto d_seq = make_seq_meta(&seq_data, /*is_prompt=*/false, {10, 11}, /*seqlen_q=*/2, /*seqlen_k=*/8, /*state_id=*/-1);
        PrepareArgs p_args = make_valid_prompt_args(&p_seq);
        expect_fail_closed("prepare_prompt_v4 negative state_id", [&] { (void)prepare_prompt_v4(p_args); });
        PrepareArgs d_args = make_valid_decode_args(&d_seq);
        expect_fail_closed("prepare_decode_v4 negative state_id", [&] { (void)prepare_decode_v4(d_args); });
    }

    // 4. Out-of-bounds block_table must fail closed in prompt (L60) and decode (L85-86).
    {
        // block_size=8, ratio=2 => compressed_block_size=4.
        // seqlen_k=10 => compressed_idx up to 4 => block_idx = 4 / 4 = 1, requires block_table.size() >= 2.
        auto p_seq_short = make_seq_meta(&seq_data, /*is_prompt=*/true, {10}, /*seqlen_q=*/10, /*seqlen_k=*/10, /*state_id=*/1);
        PrepareArgs p_args = make_valid_prompt_args(&p_seq_short);
        expect_fail_closed("prepare_prompt_v4 block_table OOB", [&] { (void)prepare_prompt_v4(p_args); });

        // Decode with orig_pos=9 => (9 + 1) % 2 == 0, compressed_idx=4, block_idx=1 >= block_table.size()==1.
        auto d_seq_short = make_seq_meta(&seq_data, /*is_prompt=*/false, {10}, /*seqlen_q=*/2, /*seqlen_k=*/10, /*state_id=*/1);
        PrepareArgs d_args = make_valid_decode_args(&d_seq_short);
        expect_fail_closed("prepare_decode_v4 block_table OOB", [&] { (void)prepare_decode_v4(d_args); });

        // Empty block_table on prompt and decode.
        auto p_seq_empty = make_seq_meta(&seq_data, /*is_prompt=*/true, {}, /*seqlen_q=*/4, /*seqlen_k=*/4, /*state_id=*/1);
        PrepareArgs p_args_empty = make_valid_prompt_args(&p_seq_empty);
        expect_fail_closed("prepare_prompt_v4 empty block_table", [&] { (void)prepare_prompt_v4(p_args_empty); });

        auto d_seq_empty = make_seq_meta(&seq_data, /*is_prompt=*/false, {}, /*seqlen_q=*/2, /*seqlen_k=*/2, /*state_id=*/1);
        PrepareArgs d_args_empty = make_valid_decode_args(&d_seq_empty);
        expect_fail_closed("prepare_decode_v4 empty block_table", [&] { (void)prepare_decode_v4(d_args_empty); });
    }

    // 5. Negative window_size, non-positive block_size with compress_ratios, and YoCo COMPACT with null seq_data must fail closed.
    {
        auto d_seq = make_seq_meta(&seq_data, /*is_prompt=*/false, {10, 11}, /*seqlen_q=*/2, /*seqlen_k=*/8, /*state_id=*/1);
        PrepareArgs d_args = make_valid_decode_args(&d_seq);
        d_args.window_size = -1;
        expect_fail_closed("prepare_decode_v4 negative window_size", [&] { (void)prepare_decode_v4(d_args); });

        PrepareArgs p_bad_bs = make_valid_prompt_args(&d_seq);
        p_bad_bs.block_size = 0;
        expect_fail_closed("prepare_prompt_v4 block_size=0", [&] { (void)prepare_prompt_v4(p_bad_bs); });

        auto p_seq_yoco = make_seq_meta(&seq_data, /*is_prompt=*/true, {10, 11}, /*seqlen_q=*/8, /*seqlen_k=*/8, /*state_id=*/1);
        p_seq_yoco.seq_data = nullptr;
        PrepareArgs p_yoco_args = make_valid_prompt_args(&p_seq_yoco);
        p_yoco_args.yoco_prefill_truncation_mode = YocoPrefillTruncationMode::COMPACT;
        p_yoco_args.yoco_prefill_keep_tokens = 4;
        expect_fail_closed("prepare_prompt_v4 YoCo null seq_data", [&] { (void)prepare_prompt_v4(p_yoco_args); });
    }

    // 6. Positive controls: valid prompt (with YoCo COMPACT) and valid decode produce exact expected values.
    {
        // Prompt: block_size=8, ratio=2 => compressed_block_size=4, seqlen_q=seqlen_k=10, block_table={3, 7}, state_id=2, swa_block_size=4.
        auto p_seq = make_seq_meta(&seq_data, /*is_prompt=*/true, {3, 7}, /*seqlen_q=*/10, /*seqlen_k=*/10, /*state_id=*/2);
        PrepareArgs p_args = make_valid_prompt_args(&p_seq);
        p_args.yoco_prefill_truncation_mode = YocoPrefillTruncationMode::COMPACT;
        p_args.yoco_prefill_keep_tokens = 8;
        py::dict p_res = prepare_prompt_v4(p_args);

        auto slot_ca_dict = p_res["slot_mapping_store_ca"].cast<py::dict>();
        auto slot_ca = slot_ca_dict["2"].cast<torch::Tensor>();
        // j in [0..4]: blocks [3,3,3,3,7] => slots [12, 13, 14, 15, 28].
        const int32_t expected_p_ca[5] = {12, 13, 14, 15, 28};
        if (slot_ca.numel() != 5) {
            std::cerr << "unexpected prompt slot_mapping_store_ca numel=" << slot_ca.numel() << "\n";
            return 1;
        }
        for (int i = 0; i < 5; ++i) {
            if (slot_ca.data_ptr<int32_t>()[i] != expected_p_ca[i]) {
                std::cerr << "prompt slot_mapping_store_ca[" << i << "] mismatch\n";
                return 1;
            }
        }
        auto slot_swa = p_res["slot_mapping_store_swa"].cast<torch::Tensor>();
        // Last 4 tokens (j=6,7,8,9): state_id*4 + j%4 = 8 + {2,3,0,1} = {10,11,8,9}; earlier tokens = -1.
        const int32_t expected_p_swa[10] = {-1, -1, -1, -1, -1, -1, 10, 11, 8, 9};
        for (int i = 0; i < 10; ++i) {
            if (slot_swa.data_ptr<int32_t>()[i] != expected_p_swa[i]) {
                std::cerr << "prompt slot_mapping_store_swa[" << i << "] mismatch\n";
                return 1;
            }
        }
        auto yoco_swa = p_res["yoco_consumer_slot_mapping_store_swa"].cast<torch::Tensor>();
        // data_len=16, keep_tokens=8 => rect_lo=8, clip_prefix=8 => j in {8,9}, in_rect=true => slots {8, 9}.
        if (yoco_swa.numel() != 2 || yoco_swa.data_ptr<int32_t>()[0] != 8 || yoco_swa.data_ptr<int32_t>()[1] != 9) {
            std::cerr << "prompt yoco_consumer_slot_mapping_store_swa mismatch\n";
            return 1;
        }
    }

    {
        // Decode: block_size=8, ratio=2 => compressed_block_size=4, seqlen_q=2, seqlen_k=10 (orig_pos=8,9),
        // block_table={3, 7}, state_id=2, swa_block_size=4, window_size=4.
        auto d_seq = make_seq_meta(&seq_data, /*is_prompt=*/false, {3, 7}, /*seqlen_q=*/2, /*seqlen_k=*/10, /*state_id=*/2);
        PrepareArgs d_args = make_valid_decode_args(&d_seq);
        py::dict d_res = prepare_decode_v4(d_args);

        auto slot_ca_dict = d_res["slot_mapping_store_ca"].cast<py::dict>();
        auto slot_ca = slot_ca_dict["2"].cast<torch::Tensor>();
        // orig_pos=8 => pad (-1); orig_pos=9 => compressed_idx=4 => block_table[1]*4 + 0 = 28.
        if (slot_ca.numel() != 2 || slot_ca.data_ptr<int32_t>()[0] != -1 || slot_ca.data_ptr<int32_t>()[1] != 28) {
            std::cerr << "decode slot_mapping_store_ca mismatch\n";
            return 1;
        }
        auto kv_swa = d_res["kv_swa_index_offset_len"].cast<torch::Tensor>();
        // j=0: orig_pos=8, real_window=4 => start=5 => 2*4 + 5%4 = 9, len=4.
        // j=1: orig_pos=9, real_window=4 => start=6 => 2*4 + 6%4 = 10, len=4.
        const int32_t *kv_swa_ptr = kv_swa.data_ptr<int32_t>();
        if (kv_swa.numel() != 4 || kv_swa_ptr[0] != 9 || kv_swa_ptr[1] != 4 || kv_swa_ptr[2] != 10 || kv_swa_ptr[3] != 4) {
            std::cerr << "decode kv_swa_index_offset_len mismatch\n";
            return 1;
        }
    }

    return 0;
}
"""


def test_prepare_v4_block_table_and_swa_guards(tmp_path: Path) -> None:
    """Compila e executa `prepare_tensor_input_v4.cpp` real contra stubs mínimos de Torch/pybind11.

    Valida rejeição fail-closed (`FAIL_CLOSED`) para `p_seq == nullptr`, `block_table` fora dos limites
    (prompt L60 e decode L85-86), `swa_block_size <= 0`, `state_id < 0`, `window_size < 0`,
    `block_size <= 0` e `seq_data == nullptr` no modo YoCo, além de controles positivos.
    """
    compiler = _find_cxx_compiler()
    stub_inc = tmp_path / "stubs"
    (stub_inc / "torch").mkdir(parents=True)
    (stub_inc / "pybind11").mkdir(parents=True)

    (stub_inc / "torch" / "extension.h").write_text(_PREPARE_V4_TORCH_EXTENSION_H, encoding="utf-8")
    (stub_inc / "torch" / "types.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")
    (stub_inc / "pybind11" / "pybind11.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")
    (stub_inc / "pybind11" / "numpy.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")

    harness = tmp_path / "prepare_v4_harness.cpp"
    harness.write_text(_PREPARE_V4_HARNESS_CPP, encoding="utf-8")
    binary = tmp_path / "prepare_v4_harness"

    cmd = [
        compiler,
        "-std=c++20",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Wno-unused-parameter",
        "-DDEEPINFER_SPAN_BOUNDS_CHECK=1",
        "-I",
        str(stub_inc),
        "-I",
        str(_CSRC_DIR),
        str(_CSRC_DIR / "engine" / "input_metadata" / "prepare_tensor_input_v4.cpp"),
        str(_CSRC_DIR / "engine" / "input_metadata" / "block_load_plan.cpp"),
        str(harness),
        "-o",
        str(binary),
    ]
    res_compile = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res_compile.returncode == 0, f"Falha ao compilar prepare_tensor_input_v4.cpp:\n{res_compile.stderr}"

    res_run = subprocess.run([str(binary)], capture_output=True, text=True, check=False)
    assert res_run.returncode == 0, f"Harness prepare_tensor_input_v4 falhou:\nSTDOUT:\n{res_run.stdout}\nSTDERR:\n{res_run.stderr}"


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


_LOCKABLE_RAII_HARNESS_CPP = r"""
#include <chrono>
#include <functional>
#include <future>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>

#include <torch/extension.h>

namespace py = pybind11;

#include "engine/block_manager.hpp"

static_assert(std::is_nothrow_destructible_v<BlockManagerMutexAcquire>,
    "BlockManagerMutexAcquire destructor must be noexcept");
static_assert(!std::is_copy_constructible_v<BlockManagerMutexAcquire>,
    "BlockManagerMutexAcquire must not be copy-constructible");
static_assert(!std::is_copy_assignable_v<BlockManagerMutexAcquire>,
    "BlockManagerMutexAcquire must not be copy-assignable");
static_assert(!std::is_move_constructible_v<BlockManagerMutexAcquire>,
    "BlockManagerMutexAcquire must not be move-constructible");
static_assert(!std::is_move_assignable_v<BlockManagerMutexAcquire>,
    "BlockManagerMutexAcquire must not be move-assignable");
static_assert(noexcept(std::declval<BlockManager &>().unlock()),
    "BlockManager::unlock() must be noexcept");
static_assert(std::is_same_v<decltype(std::declval<BlockManager &>().acquire_lock()), std::unique_lock<std::timed_mutex>>,
    "BlockManager::acquire_lock() must return std::unique_lock<std::timed_mutex>");
static_assert(deepinfer::Lockable::kDefaultLockTimeout == std::chrono::seconds(20),
    "Lockable default timeout must remain 20s");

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

static bool can_acquire_from_other_thread(const std::shared_ptr<BlockManager> &mgr, std::chrono::milliseconds timeout) {
    bool acquired = false;
    std::thread probe([&] {
        try {
            auto guard = mgr->acquire_lock(timeout);
            acquired = guard.owns_lock();
        } catch (const std::runtime_error &) {
            acquired = false;
        }
    });
    probe.join();
    return acquired;
}

int main() {
    auto block_manager = std::make_shared<BlockManager>(8);
    auto state_manager = std::make_shared<BlockManager>(8);

    // 1. Default timeout is 20s; negative timeout fails closed.
    if (block_manager->lock_timeout() != std::chrono::seconds(20)) {
        std::cerr << "unexpected default lock_timeout\n";
        return 1;
    }
    expect_fail_closed("negative lock_timeout", [&] {
        block_manager->set_lock_timeout(std::chrono::milliseconds(-1));
    });

    block_manager->set_lock_timeout(std::chrono::milliseconds(50));
    state_manager->set_lock_timeout(std::chrono::milliseconds(50));

    // 2. RAII rollback: when block_manager is contended and times out, state_manager
    //    must be automatically unlocked before the exception propagates.
    {
        std::promise<void> bm_locked;
        std::promise<void> release_bm;
        auto bm_locked_fut = bm_locked.get_future();
        auto release_bm_fut = release_bm.get_future();

        std::thread holder([&] {
            auto hold_guard = block_manager->acquire_lock();
            bm_locked.set_value();
            release_bm_fut.wait();
        });
        bm_locked_fut.wait();

        expect_fail_closed("BlockManagerMutexAcquire contended block_manager timeout", [&] {
            BlockManagerMutexAcquire guard(block_manager, state_manager);
            (void)guard;
        });

        // While holder STILL owns block_manager, state_manager MUST be free (rollback succeeded).
        if (!can_acquire_from_other_thread(state_manager, std::chrono::milliseconds(50))) {
            std::cerr << "state_manager remained locked after BlockManagerMutexAcquire constructor exception!\n";
            release_bm.set_value();
            holder.join();
            return 1;
        }

        release_bm.set_value();
        holder.join();
    }

    // 3. RAII rollback on null block_manager and aliased managers.
    {
        std::shared_ptr<BlockManager> null_bm;
        expect_fail_closed("BlockManagerMutexAcquire null block_manager", [&] {
            BlockManagerMutexAcquire guard(null_bm, state_manager);
            (void)guard;
        });
        if (!can_acquire_from_other_thread(state_manager, std::chrono::milliseconds(50))) {
            std::cerr << "state_manager leaked after null block_manager rejection!\n";
            return 1;
        }

        expect_fail_closed("BlockManagerMutexAcquire aliased managers", [&] {
            BlockManagerMutexAcquire guard(state_manager, state_manager);
            (void)guard;
        });
        if (!can_acquire_from_other_thread(state_manager, std::chrono::milliseconds(50))) {
            std::cerr << "state_manager leaked after aliased manager rejection!\n";
            return 1;
        }
    }

    // 4. GIL held rejection is fail-closed and leaves both mutexes unlocked.
    deepinfer_engine_stub::g_py_gil_held = 1;
    expect_fail_closed("acquire_lock with GIL held", [&] { (void)block_manager->acquire_lock(); });
    expect_fail_closed("BlockManagerMutexAcquire with GIL held", [&] {
        BlockManagerMutexAcquire guard(block_manager, state_manager);
        (void)guard;
    });
    deepinfer_engine_stub::g_py_gil_held = 0;
    if (!can_acquire_from_other_thread(state_manager, std::chrono::milliseconds(50)) ||
        !can_acquire_from_other_thread(block_manager, std::chrono::milliseconds(50))) {
        std::cerr << "mutexes remained locked after GIL-held rejection!\n";
        return 1;
    }

    // 5. Active mutual exclusion during BlockManagerMutexAcquire scope and clean release on scope exit.
    {
        BlockManagerMutexAcquire guard(block_manager, state_manager);
        if (can_acquire_from_other_thread(state_manager, std::chrono::milliseconds(20))) {
            std::cerr << "state_manager was not actually locked by BlockManagerMutexAcquire!\n";
            return 1;
        }
        if (can_acquire_from_other_thread(block_manager, std::chrono::milliseconds(20))) {
            std::cerr << "block_manager was not actually locked by BlockManagerMutexAcquire!\n";
            return 1;
        }
    }
    if (!can_acquire_from_other_thread(state_manager, std::chrono::milliseconds(50)) ||
        !can_acquire_from_other_thread(block_manager, std::chrono::milliseconds(50))) {
        std::cerr << "mutexes were not released when BlockManagerMutexAcquire exited scope!\n";
        return 1;
    }

    // 6. Single-lock mode (state_manager == nullptr).
    {
        std::shared_ptr<BlockManager> null_state;
        BlockManagerMutexAcquire guard(block_manager, null_state);
        if (can_acquire_from_other_thread(block_manager, std::chrono::milliseconds(20))) {
            std::cerr << "block_manager was not locked in single-lock mode!\n";
            return 1;
        }
    }
    if (!can_acquire_from_other_thread(block_manager, std::chrono::milliseconds(50))) {
        std::cerr << "block_manager was not released after single-lock scope exit!\n";
        return 1;
    }

    // 7. BlockManager::reset() exception safety: throwing inside blocks.reset() must release the lock.
    auto allocated = block_manager->allocate_nolock(1);
    bool reset_threw = false;
    try {
        block_manager->reset();
    } catch (const std::runtime_error &) {
        reset_threw = true;
    }
    if (!reset_threw) {
        std::cerr << "expected BlockManager::reset() to throw while blocks are allocated\n";
        return 1;
    }
    if (!can_acquire_from_other_thread(block_manager, std::chrono::milliseconds(50))) {
        std::cerr << "BlockManager::reset() leaked mutex on exception!\n";
        return 1;
    }
    block_manager->free_blocks(allocated);
    block_manager->reset();

    // 8. Manual lock()/unlock() compatibility for Python bindings.
    block_manager->lock();
    if (can_acquire_from_other_thread(block_manager, std::chrono::milliseconds(20))) {
        std::cerr << "BlockManager::lock() did not hold mutex!\n";
        return 1;
    }
    block_manager->unlock();
    if (!can_acquire_from_other_thread(block_manager, std::chrono::milliseconds(50))) {
        std::cerr << "BlockManager::unlock() did not release mutex!\n";
        return 1;
    }
    return 0;
}
"""


def test_block_manager_timed_mutex_raii_rollback(tmp_path: Path) -> None:
    """Compila e executa `lockable.hpp` e `block_manager.hpp` reais com ASan/UBSan validando `std::timed_mutex` e rollback RAII.

    Falha imediatamente se `Lockable` reintroduzir `pthread_mutex_t`/`clock_gettime`/`abort()` ou se
    `BlockManagerMutexAcquire` vazar `state_manager` em exceção no construtor ou perder destrutor `noexcept`.
    """
    lockable_src = (_CSRC_DIR / "utils" / "lockable.hpp").read_text(encoding="utf-8")
    assert "std::timed_mutex" in lockable_src
    assert "std::unique_lock<std::timed_mutex>" in lockable_src
    assert "try_lock_for" in lockable_src
    for forbidden in (
        "pthread_mutex_t",
        "PTHREAD_ERRORCHECK_MUTEX_INITIALIZER_NP",
        "pthread_mutex_clocklock",
        "clock_gettime",
        "abort(",
    ):
        assert forbidden not in lockable_src, f"Símbolo legado proibido encontrado em lockable.hpp: {forbidden}"
    compiler = _find_cxx_compiler()
    stub_inc = tmp_path / "stubs"
    (stub_inc / "torch").mkdir(parents=True)
    (stub_inc / "pybind11").mkdir(parents=True)

    (stub_inc / "torch" / "extension.h").write_text(_ENGINE_TORCH_EXTENSION_H, encoding="utf-8")
    (stub_inc / "torch" / "torch.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")
    (stub_inc / "pybind11" / "pybind11.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")
    (stub_inc / "pybind11" / "numpy.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")

    harness = tmp_path / "lockable_raii_harness.cpp"
    harness.write_text(_LOCKABLE_RAII_HARNESS_CPP, encoding="utf-8")
    binary = tmp_path / "lockable_raii_harness"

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
    assert res_run.returncode == 0, (
        f"Harness lockable/BlockManagerMutexAcquire falhou:\nSTDOUT:\n{res_run.stdout}\nSTDERR:\n{res_run.stderr}"
    )


_SCHEDULER_OUTPUTS_CAPSULE_HARNESS_CPP = r"""
#include <cstdint>
#include <functional>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "engine/scheduler.hpp"
#include "engine/zos.hpp"

namespace deepinfer::engine {

void pybind_engine_scheduler(pybind11::module &engine);

void update_metadata_for_sampling_zos(::SchedulerOutputs &, const std::vector<::SequenceMetadata *> &, const torch::Tensor &,
    const torch::Tensor &, int) {}

} // namespace deepinfer::engine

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

static py::object make_scheduler_config() {
    py::object cfg(false);
    cfg.int_attrs_["max_model_len"] = 128;
    cfg.int_attrs_["runtime_max_model_len"] = 128;
    cfg.int_attrs_["max_num_batched_tokens"] = 64;
    cfg.int_attrs_["max_num_seqs"] = 8;
    cfg.bool_attrs_["stop_preempted_request"] = false;
    cfg.bool_attrs_["chunked_prefill"] = false;
    cfg.int_attrs_["engine_type"] = 0;
    cfg.int_attrs_["prefill_attempt_interval"] = 1;
    cfg.int_attrs_["prefill_any_attempt_interval"] = 1;
    return cfg;
}

int main() {
    // 1. Register real pybind_scheduler.cpp bindings and verify all three properties are registered.
    py::PropertyRegistry<SchedulerOutputs>::int_array_getters.clear();
    py::module mod;
    deepinfer::engine::pybind_engine_scheduler(mod);

    auto &getters = py::PropertyRegistry<SchedulerOutputs>::int_array_getters;
    for (const char *prop : {"clone_states", "clone_blocks", "zero_states"}) {
        if (getters.find(prop) == getters.end()) {
            std::cerr << "missing registered SchedulerOutputs property: " << prop << "\n";
            return 1;
        }
    }

    // 2. Non-empty snapshots: verify zero-copy pointer identity, read-only flag, refcount bump,
    //    survival after `del SchedulerOutputs` + Scheduler clear/destruction under ASAN, and clean release.
    std::weak_ptr<const std::vector<int>> weak_clone_states;
    std::weak_ptr<const std::vector<int>> weak_clone_blocks;
    std::weak_ptr<const std::vector<int>> weak_zero_states;
    {
        py::array_t<int> arr_clone_states;
        py::array_t<int> arr_clone_blocks;
        py::array_t<int> arr_zero_states;
        {
            auto bm = std::make_shared<BlockManager>(16);
            auto sm = std::make_shared<BlockManager>(16);
            auto pg = std::make_shared<c10d::ProcessGroup>();
            std::vector<int> engram_tbl;
            Scheduler sched(16, bm, sm, /*eos=*/2, pg, make_scheduler_config(), /*truncate_len=*/0, /*lookahead=*/0,
                /*prefill_max_sum_seqlen_k=*/128, nullptr, engram_tbl, /*cp_size=*/1, /*vocab_size=*/100, /*log_stats=*/false);

            sched.clone_states = {1, 2, 3, 0};
            sched.clone_blocks = {2, 3, 1, 0};
            sched.zero_states = {0, 2, 3};

            auto outputs = sched._make_outputs({}, /*prompt_run=*/false, /*num_batched_tokens=*/0, {}, {}, {}, 0);
            weak_clone_states = outputs->clone_states;
            weak_clone_blocks = outputs->clone_blocks;
            weak_zero_states = outputs->zero_states;

            // Mutate/clear Scheduler scratch vectors (simulating next schedule() step) before accessing properties.
            sched.clone_states.assign(64, 999);
            sched.clone_states.clear();
            sched.clone_states.shrink_to_fit();
            sched.clone_blocks.assign(64, 888);
            sched.clone_blocks.clear();
            sched.clone_blocks.shrink_to_fit();
            sched.zero_states.assign(64, 777);
            sched.zero_states.clear();
            sched.zero_states.shrink_to_fit();

            const int *expected_cs_ptr = outputs->clone_states->data();
            const int *expected_cb_ptr = outputs->clone_blocks->data();
            const int *expected_zs_ptr = outputs->zero_states->data();

            arr_clone_states = getters.at("clone_states")(*outputs);
            arr_clone_blocks = getters.at("clone_blocks")(*outputs);
            arr_zero_states = getters.at("zero_states")(*outputs);

            // Zero-copy pointer equality against SchedulerOutputs snapshot storage.
            if (arr_clone_states.data() != expected_cs_ptr || arr_clone_blocks.data() != expected_cb_ptr ||
                arr_zero_states.data() != expected_zs_ptr) {
                std::cerr << "SchedulerOutputs arrays are not zero-copy views of shared_ptr snapshots!\n";
                return 1;
            }

            // Read-only flag enforced on both array and buffer_info; mutable_data() must fail closed.
            if (arr_clone_states.writeable() || arr_clone_blocks.writeable() || arr_zero_states.writeable()) {
                std::cerr << "SchedulerOutputs arrays must be read-only (writeable == false)!\n";
                return 1;
            }
            if (!arr_clone_states.request().readonly || !arr_clone_blocks.request().readonly || !arr_zero_states.request().readonly) {
                std::cerr << "buffer_info.readonly must be true for SchedulerOutputs arrays!\n";
                return 1;
            }
            expect_fail_closed("clone_states mutable_data on read-only array", [&] { (void)arr_clone_states.mutable_data(); });
            expect_fail_closed("clone_blocks mutable_data on read-only array", [&] { (void)arr_clone_blocks.mutable_data(); });
            expect_fail_closed("zero_states mutable_data on read-only array", [&] { (void)arr_zero_states.mutable_data(); });

            // Capsule must retain shared_ptr ownership (use_count >= 2 while SchedulerOutputs is still alive).
            if (!arr_clone_states.has_capsule_owner() || !arr_clone_blocks.has_capsule_owner() || !arr_zero_states.has_capsule_owner()) {
                std::cerr << "SchedulerOutputs arrays are missing an owning py::capsule!\n";
                return 1;
            }
            if (outputs->clone_states.use_count() < 2 || outputs->clone_blocks.use_count() < 2 || outputs->zero_states.use_count() < 2) {
                std::cerr << "py::capsule did not increment shared_ptr refcount!\n";
                return 1;
            }

            // Simulate `del SchedulerOutputs` explicitly before leaving inner scope.
            outputs.reset();
        }

        // Both Scheduler AND SchedulerOutputs are now destroyed!
        // Under ASAN, reading these views immediately triggers heap-use-after-free if the capsule failed to retain ownership.
        if (weak_clone_states.expired() || weak_clone_blocks.expired() || weak_zero_states.expired()) {
            std::cerr << "shared_ptr snapshot expired after del SchedulerOutputs while NumPy views are still alive!\n";
            return 1;
        }
        auto cs = arr_clone_states.unchecked<2>();
        auto cb = arr_clone_blocks.unchecked<2>();
        auto zs = arr_zero_states.unchecked<1>();
        if (arr_clone_states.ndim() != 2 || arr_clone_states.shape()[0] != 2 || arr_clone_states.shape()[1] != 2 ||
            cs(0, 0) != 1 || cs(0, 1) != 2 || cs(1, 0) != 3 || cs(1, 1) != 0) {
            std::cerr << "clone_states data corrupted after del SchedulerOutputs!\n";
            return 1;
        }
        if (arr_clone_blocks.ndim() != 2 || arr_clone_blocks.shape()[0] != 2 || arr_clone_blocks.shape()[1] != 2 ||
            cb(0, 0) != 2 || cb(0, 1) != 3 || cb(1, 0) != 1 || cb(1, 1) != 0) {
            std::cerr << "clone_blocks data corrupted after del SchedulerOutputs!\n";
            return 1;
        }
        if (arr_zero_states.ndim() != 1 || arr_zero_states.shape()[0] != 3 || zs(0) != 0 || zs(1) != 2 || zs(2) != 3) {
            std::cerr << "zero_states data corrupted after del SchedulerOutputs!\n";
            return 1;
        }

        // Consumer integration: clone_and_zero_states_and_blocks consumes the read-only views post-del SchedulerOutputs.
        deepinfer_engine_stub::reset_copy_calls();
        auto states_t = torch::Tensor::make({4, 8}, torch::kFloat32, torch::Device(torch::kCUDA), true);
        auto blocks_t = torch::Tensor::make({4, 16}, torch::kFloat32, torch::Device(torch::kCUDA), true);
        auto rel = clone_and_zero_states_and_blocks(states_t, blocks_t, arr_clone_states, arr_clone_blocks, arr_zero_states);
        const auto &rel_states = rel.get<py::array_t<int>>(0);
        const auto &rel_blocks = rel.get<py::array_t<int>>(1);
        if (rel_states.size() != 2 || rel_states.data()[0] != 1 || rel_states.data()[1] != 3 ||
            rel_blocks.size() != 2 || rel_blocks.data()[0] != 2 || rel_blocks.data()[1] != 1) {
            std::cerr << "clone_and_zero_states_and_blocks consumer mismatch on retained read-only views!\n";
            return 1;
        }
    }

    // Once all NumPy views are destroyed, the capsule deleters must have released all three snapshots (zero leak).
    if (!weak_clone_states.expired() || !weak_clone_blocks.expired() || !weak_zero_states.expired()) {
        std::cerr << "shared_ptr snapshot leaked after NumPy views were destroyed!\n";
        return 1;
    }

    // 3. Empty snapshots must also be read-only with shapes [0, 2], [0, 2], [0].
    {
        SchedulerOutputs empty_out({}, false, 0, {}, {}, {}, 0, nullptr, nullptr, nullptr);
        auto ecs = getters.at("clone_states")(empty_out);
        auto ecb = getters.at("clone_blocks")(empty_out);
        auto ezs = getters.at("zero_states")(empty_out);
        if (ecs.writeable() || ecb.writeable() || ezs.writeable()) {
            std::cerr << "empty SchedulerOutputs views must be read-only!\n";
            return 1;
        }
        if (ecs.ndim() != 2 || ecs.shape()[0] != 0 || ecs.shape()[1] != 2 ||
            ecb.ndim() != 2 || ecb.shape()[0] != 0 || ecb.shape()[1] != 2 ||
            ezs.ndim() != 1 || ezs.shape()[0] != 0) {
            std::cerr << "empty SchedulerOutputs view shapes mismatch!\n";
            return 1;
        }
    }

    // 4. Fail-closed on malformed odd-length pair snapshots.
    {
        auto odd_vec = std::make_shared<const std::vector<int>>(std::vector<int>{1, 2, 3});
        SchedulerOutputs bad_out({}, false, 0, {}, {}, {}, 0, odd_vec, odd_vec, SchedulerOutputs::empty_shared_vec());
        expect_fail_closed("odd-length clone_states", [&] { (void)getters.at("clone_states")(bad_out); });
        expect_fail_closed("odd-length clone_blocks", [&] { (void)getters.at("clone_blocks")(bad_out); });
    }

    return 0;
}
"""


def test_scheduler_outputs_shared_capsule_readonly_and_lifetime(tmp_path: Path) -> None:
    """Compila e executa `csrc/engine/pybind_scheduler.cpp` real sob ASAN/UBSAN.

    Valida que `SchedulerOutputs.{clone_states,clone_blocks,zero_states}` expõem views zero-copy
    read-only retidas por `py::capsule` sobre `std::shared_ptr<const std::vector<int>>`, sobrevivendo
    a `del SchedulerOutputs` e ao `clear()`/destruição do `Scheduler` sem heap-use-after-free nem vazamentos.
    """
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

    harness = tmp_path / "scheduler_outputs_capsule_harness.cpp"
    harness.write_text(_SCHEDULER_OUTPUTS_CAPSULE_HARNESS_CPP, encoding="utf-8")
    binary = tmp_path / "scheduler_outputs_capsule_harness"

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
        str(_CSRC_DIR / "engine" / "pybind_scheduler.cpp"),
        str(harness),
        "-o",
        str(binary),
    ]
    res_compile = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res_compile.returncode == 0, f"Falha ao compilar pybind_scheduler.cpp sob ASAN:\n{res_compile.stderr}"

    res_run = subprocess.run([str(binary)], capture_output=True, text=True, check=False)
    assert res_run.returncode == 0, f"Harness ASAN SchedulerOutputs falhou:\nSTDOUT:\n{res_run.stdout}\nSTDERR:\n{res_run.stderr}"

    # Garantia estrutural (delete first, then add): nenhum py::capsule vazio remanescente e docstrings sincronizadas.
    pybind_src = (_CSRC_DIR / "engine" / "pybind_scheduler.cpp").read_text(encoding="utf-8")
    assert "py::capsule([]() {})" not in pybind_src
    assert "零拷贝借用" not in pybind_src

    engine_pyi = (_DEEPINFER_ROOT / "deepinfer" / "_C" / "engine.pyi").read_text(encoding="utf-8")
    assert "零拷贝借用进程级静态缓冲" not in engine_pyi
    assert "零拷贝借用 Scheduler 的内部存储" not in engine_pyi
    assert "def zero_states(self) -> numpy.typing.NDArray[numpy.int32]:" in engine_pyi


_REMAINING_BOUNDARIES_TORCH_EXTENSION_H = r"""
#pragma once

#include <algorithm>
#include <any>
#include <cstdint>
#include <cstring>
#include <functional>
#include <initializer_list>
#include <limits>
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

namespace deepinfer_remaining_stub {

inline void append_check_arg(std::ostringstream &oss, const std::vector<int64_t> &v) {
    oss << "[";
    for (size_t i = 0; i < v.size(); ++i) {
        if (i) oss << ", ";
        oss << v[i];
    }
    oss << "]";
}

template <typename T>
inline void append_check_arg(std::ostringstream &oss, const T &value) {
    oss << value;
}

template <typename... Args>
inline std::string format_check_msg(Args &&...args) {
    std::ostringstream oss;
    (append_check_arg(oss, std::forward<Args>(args)), ...);
    return oss.str();
}

struct CheckStream {
    bool ok_;
    std::ostringstream oss_;

    CheckStream(bool ok, const char *prefix) : ok_(ok) {
        if (!ok_) {
            oss_ << prefix;
        }
    }

    template <typename T>
    CheckStream &operator<<(const T &value) {
        if (!ok_) {
            oss_ << value;
        }
        return *this;
    }

    ~CheckStream() noexcept(false) {
        if (!ok_) {
            throw std::runtime_error(oss_.str());
        }
    }
};

} // namespace deepinfer_remaining_stub

#define TORCH_CHECK(cond, ...)                                                                        \
    do {                                                                                              \
        if (!(cond)) {                                                                                \
            throw std::runtime_error(::deepinfer_remaining_stub::format_check_msg(__VA_ARGS__));      \
        }                                                                                             \
    } while (0)

#define TORCH_CHECK_EQ(a, b) ::deepinfer_remaining_stub::CheckStream((a) == (b), "TORCH_CHECK_EQ failed: ")
#define TORCH_CHECK_NE(a, b) ::deepinfer_remaining_stub::CheckStream((a) != (b), "TORCH_CHECK_NE failed: ")
#define TORCH_CHECK_GT(a, b) ::deepinfer_remaining_stub::CheckStream((a) > (b), "TORCH_CHECK_GT failed: ")
#define TORCH_CHECK_GE(a, b) ::deepinfer_remaining_stub::CheckStream((a) >= (b), "TORCH_CHECK_GE failed: ")
#define TORCH_CHECK_LT(a, b) ::deepinfer_remaining_stub::CheckStream((a) < (b), "TORCH_CHECK_LT failed: ")
#define TORCH_CHECK_LE(a, b) ::deepinfer_remaining_stub::CheckStream((a) <= (b), "TORCH_CHECK_LE failed: ")

namespace c10 {

enum class DeviceType { CPU, CUDA };

struct Device {
    DeviceType type = DeviceType::CPU;
    Device(DeviceType t = DeviceType::CPU) : type(t) {}
    bool is_cpu() const { return type == DeviceType::CPU; }
    bool is_cuda() const { return type == DeviceType::CUDA; }
};

inline std::ostream &operator<<(std::ostream &os, const Device &d) {
    return os << (d.type == DeviceType::CPU ? "cpu" : "cuda");
}

enum class ScalarType { Bool, Byte, Int, Long, Float, Double };

inline std::ostream &operator<<(std::ostream &os, ScalarType st) {
    switch (st) {
        case ScalarType::Bool: return os << "bool";
        case ScalarType::Byte: return os << "uint8";
        case ScalarType::Int: return os << "int32";
        case ScalarType::Long: return os << "int64";
        case ScalarType::Float: return os << "float32";
        case ScalarType::Double: return os << "float64";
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

inline size_t scalar_itemsize(ScalarType st) {
    switch (st) {
        case ScalarType::Bool: return sizeof(bool);
        case ScalarType::Byte: return sizeof(uint8_t);
        case ScalarType::Int: return sizeof(int32_t);
        case ScalarType::Long: return sizeof(int64_t);
        case ScalarType::Float: return sizeof(float);
        case ScalarType::Double: return sizeof(double);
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
        t.storage_ = std::make_shared<std::vector<uint8_t>>(
            static_cast<size_t>(std::max<int64_t>(t.numel_, 1)) * scalar_itemsize(dtype), 0);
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
    void *data_ptr() const { return storage_ ? storage_->data() : nullptr; }
    template <typename T>
    T *data_ptr() const { return reinterpret_cast<T *>(data_ptr()); }
    template <typename T>
    T *mutable_data_ptr() { return reinterpret_cast<T *>(data_ptr()); }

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
inline constexpr ScalarType kBool = ScalarType::Bool;
inline constexpr ScalarType kInt32 = ScalarType::Int;
inline constexpr ScalarType kInt64 = ScalarType::Long;

inline Tensor empty(const IntArrayRef &sizes, const TensorOptions &opts) {
    return Tensor::make(sizes, opts.dt, opts.dev, true);
}

inline Tensor empty(std::initializer_list<int64_t> sizes, const TensorOptions &opts) {
    return Tensor::make(std::vector<int64_t>(sizes), opts.dt, opts.dev, true);
}

} // namespace torch

namespace pybind11 {

using ssize_t = ::ssize_t;

struct gil_scoped_release {};

template <typename... Ts>
struct call_guard {};

template <size_t Nurse, size_t Patient>
struct keep_alive {};

enum class return_value_policy { reference, reference_internal };

struct arg {
    const char *name = nullptr;
    explicit arg(const char *n) : name(n) {}
    arg &noconvert(bool = true) { return *this; }
    arg &none(bool = true) { return *this; }
    template <typename T>
    arg &operator=(T &&) { return *this; }
};

struct str {
    std::string value;
    str() = default;
    str(const char *s) : value(s ? s : "") {}
    str(std::string s) : value(std::move(s)) {}
    operator const std::string &() const { return value; }
};

struct object {
    bool none_ = true;
    std::any payload_;
    std::unordered_map<std::string, int> int_attrs_;
    std::unordered_map<std::string, bool> bool_attrs_;
    std::unordered_map<std::string, double> double_attrs_;

    object() = default;
    explicit object(bool is_none) : none_(is_none) {}
    template <typename T, typename = std::enable_if_t<!std::is_same_v<std::decay_t<T>, object> && !std::is_same_v<std::decay_t<T>, bool>>>
    object(T &&val) : none_(false), payload_(std::forward<T>(val)) {}

    bool is_none() const { return none_; }

    object attr(const char *name) const {
        object res(false);
        std::string k(name);
        if (auto it = int_attrs_.find(k); it != int_attrs_.end()) res.int_attrs_["__val__"] = it->second;
        if (auto it = bool_attrs_.find(k); it != bool_attrs_.end()) res.bool_attrs_["__val__"] = it->second;
        if (auto it = double_attrs_.find(k); it != double_attrs_.end()) res.double_attrs_["__val__"] = it->second;
        return res;
    }

    template <typename T>
    T cast() const {
        if constexpr (std::is_same_v<T, object>) {
            return *this;
        } else if (payload_.has_value()) {
            return std::any_cast<T>(payload_);
        } else if constexpr (std::is_same_v<T, bool>) {
            auto it = bool_attrs_.find("__val__");
            return it != bool_attrs_.end() ? it->second : false;
        } else if constexpr (std::is_same_v<T, int>) {
            auto it = int_attrs_.find("__val__");
            return it != int_attrs_.end() ? it->second : 0;
        } else if constexpr (std::is_same_v<T, int64_t>) {
            auto it = int_attrs_.find("__val__");
            return it != int_attrs_.end() ? static_cast<int64_t>(it->second) : int64_t{0};
        } else if constexpr (std::is_same_v<T, uint64_t>) {
            auto it = int_attrs_.find("__val__");
            return it != int_attrs_.end() ? static_cast<uint64_t>(it->second) : uint64_t{0};
        } else if constexpr (std::is_same_v<T, double>) {
            auto it = double_attrs_.find("__val__");
            return it != double_attrs_.end() ? it->second : 0.0;
        } else {
            return T{};
        }
    }
};

inline object none() { return object(true); }

struct dict : object {
    std::shared_ptr<std::unordered_map<std::string, object>> map_ =
        std::make_shared<std::unordered_map<std::string, object>>();

    dict() : object(false) {}

    struct EntryProxy {
        std::shared_ptr<std::unordered_map<std::string, object>> map_;
        std::string key_;

        template <typename T>
        EntryProxy &operator=(T &&val) {
            (*map_)[key_] = object(std::forward<T>(val));
            return *this;
        }

        template <typename T>
        T cast() const {
            return map_->at(key_).cast<T>();
        }
    };

    EntryProxy operator[](const char *key) { return EntryProxy{map_, key}; }
    EntryProxy operator[](const str &key) { return EntryProxy{map_, key.value}; }
    EntryProxy operator[](const char *key) const { return EntryProxy{map_, key}; }
    EntryProxy operator[](const str &key) const { return EntryProxy{map_, key.value}; }

    bool contains(const char *key) const { return map_->find(key) != map_->end(); }
};

struct capsule {
    capsule() = default;
    capsule(void *, void (*)(void *)) {}
};

struct iterable : object {
    std::vector<object> items;
    auto begin() { return items.begin(); }
    auto end() { return items.end(); }
};

template <typename T>
inline object cast(T *, return_value_policy) {
    return object(false);
}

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
};

template <typename T, int ExtraFlags = 0>
class array_t : public object {
public:
    array_t() = default;

    explicit array_t(std::initializer_list<ssize_t> shape) : object(false) {
        shape_ = shape.size() > 0 ? *shape.begin() : 0;
        if (shape_ > 0) {
            storage_ = std::make_shared<std::vector<T>>(static_cast<size_t>(shape_), T{});
        } else {
            storage_ = std::make_shared<std::vector<T>>();
        }
    }

    array_t(std::initializer_list<ssize_t>, std::initializer_list<ssize_t>, T *, capsule) : object(false) {}

    static array_t from_vector(std::vector<T> data) {
        array_t arr;
        arr.none_ = false;
        arr.shape_ = static_cast<ssize_t>(data.size());
        arr.storage_ = std::make_shared<std::vector<T>>(std::move(data));
        return arr;
    }

    static array_t with_synthetic_shape(ssize_t fake_len) {
        array_t arr;
        arr.none_ = false;
        arr.shape_ = fake_len;
        arr.storage_ = std::make_shared<std::vector<T>>();
        return arr;
    }

    struct UncheckedView {
        const T *ptr_ = nullptr;
        ssize_t n_ = 0;
        ssize_t shape(ssize_t) const { return n_; }
        const T *data(ssize_t i) const {
            if (i < 0 || i >= n_ || ptr_ == nullptr) {
                throw std::runtime_error("UB_TRAP: unchecked::data() called on empty or OOB array");
            }
            return ptr_ + i;
        }
    };

    struct MutableUncheckedView {
        T *ptr_ = nullptr;
        ssize_t n_ = 0;
        ssize_t shape(ssize_t) const { return n_; }
        T *mutable_data(ssize_t i) {
            if (i < 0 || i >= n_ || ptr_ == nullptr) {
                throw std::runtime_error("UB_TRAP: mutable_unchecked::mutable_data() called on empty or OOB array");
            }
            return ptr_ + i;
        }
    };

    template <ssize_t Dims>
    UncheckedView unchecked() const {
        const T *p = (storage_ && !storage_->empty()) ? storage_->data() : nullptr;
        return UncheckedView{p, shape_};
    }

    template <ssize_t Dims>
    MutableUncheckedView mutable_unchecked() {
        T *p = (storage_ && !storage_->empty()) ? storage_->data() : nullptr;
        return MutableUncheckedView{p, shape_};
    }

    ssize_t size() const { return shape_; }
    const std::vector<T> &values() const {
        static const std::vector<T> kEmpty;
        return storage_ ? *storage_ : kEmpty;
    }
    explicit operator bool() const { return !none_; }
    buffer_info request() const { return buffer_info{}; }
    static array_t ensure(const object &) { return array_t{}; }

private:
    ssize_t shape_ = 0;
    std::shared_ptr<std::vector<T>> storage_;
};

template <typename... Args>
struct init_tag {};

template <typename... Args>
inline init_tag<Args...> init() {
    return {};
}

template <typename Fn>
inline init_tag<Fn> init(Fn &&) {
    return {};
}

using EncodeCompressedFn = std::function<array_t<int32_t>(
    array_t<int32_t, array::c_style>, array_t<int32_t, array::c_style>, int32_t)>;

class module {
public:
    struct AttrProxy {
        template <typename T>
        AttrProxy &operator=(T &&) { return *this; }
    };

    AttrProxy attr(const char *) { return {}; }

    static EncodeCompressedFn &registered_encode_compressed() {
        static EncodeCompressedFn fn;
        return fn;
    }

    template <typename Fn, typename... Extra>
    module &def(const char *name, Fn &&fn, Extra &&...) {
        if (std::string(name) == "encode_compressed") {
            if constexpr (std::is_invocable_r_v<array_t<int32_t>, Fn, array_t<int32_t, array::c_style>,
                              array_t<int32_t, array::c_style>, int32_t>) {
                registered_encode_compressed() = std::forward<Fn>(fn);
            }
        }
        return *this;
    }
};

template <typename EnumT>
class enum_ {
public:
    enum_(module &, const char *) {}
    enum_ &value(const char *, EnumT) { return *this; }
};

template <typename T, typename... Options>
class class_ {
public:
    class_(module &, const char *) {}
    template <typename... Args>
    class_ &def(Args &&...) { return *this; }
    template <typename... Args>
    class_ &def_property(Args &&...) { return *this; }
    template <typename... Args>
    class_ &def_property_readonly(Args &&...) { return *this; }
    template <typename... Args>
    class_ &def_readonly(Args &&...) { return *this; }
    template <typename... Args>
    class_ &def_readwrite(Args &&...) { return *this; }
};

} // namespace pybind11

namespace py = pybind11;
"""

_REMAINING_BOUNDARIES_HARNESS_CPP = r"""
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "engine/input_metadata/prepare_tensor_input.hpp"
#include "engine/process_output.hpp"
#include "engine/sequence.hpp"
#include "engine/zos.hpp"

namespace deepinfer::engine {

void pybind_engine_sequence(pybind11::module &engine);

std::tuple<std::optional<torch::Tensor>, std::optional<torch::Tensor>, std::optional<torch::Tensor>, bool> prepare_zos_inputs(
    const std::vector<::SequenceMetadata *> &, const std::vector<::SequenceMetadata *> &, int64_t, int) {
    return {std::nullopt, std::nullopt, std::nullopt, false};
}

PreparedDecodeZOSInputs prepare_decode_zos_inputs(
    const ::PrepareArgs &, const std::optional<torch::Tensor> &, bool, int, int) {
    return {};
}

} // namespace deepinfer::engine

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

static SequenceMetadata make_meta(SequenceData *seq_data, SequenceData *compressed_seq_data, bool is_prompt,
    std::vector<int> block_table, int seqlen_q, int seqlen_k) {
    py::object dummy_params(false);
    return SequenceMetadata("req-1", /*seq_id=*/1, is_prompt, seq_data, compressed_seq_data, py::none(), dummy_params,
        std::move(block_table), seqlen_q, seqlen_k, /*last_output_token=*/-1, {}, {}, /*mtp_info_write_slot=*/0, /*state_id=*/0);
}

static Sequence make_sequence(std::vector<int> tokens, int block_size) {
    SequenceInit init;
    init.request.request_id = "seq-1";
    init.request.seq_id = 1;
    init.input.tokens = SequenceData(std::move(tokens));
    init.cache.block_size = block_size;
    init.generation.params = py::object(false);
    return Sequence(std::move(init));
}

int main() {
    SequenceData valid_tokens(std::vector<int>{10, 20, 30, 40});
    SequenceData valid_compressed(std::vector<int>{1, 2, 3, 4});

    // === 1. prepare_tensor_input_base.cpp ===
    {
        // 1a. make_paged_block_load_plan: null p_seq & negative seqlen_k fail closed.
        PrepareArgs plan_args;
        plan_args.block_size = 8;
        plan_args.seq_metadata_list = {nullptr};
        expect_fail_closed("make_paged_block_load_plan null p_seq", [&] { (void)make_paged_block_load_plan(plan_args, 2); });

        auto neg_k_meta = make_meta(&valid_tokens, &valid_compressed, true, {0}, 2, -2);
        plan_args.seq_metadata_list = {&neg_k_meta};
        expect_fail_closed("make_paged_block_load_plan negative seqlen_k", [&] { (void)make_paged_block_load_plan(plan_args, 2); });

        // 1b. prepare_prompt_base / prepare_decode_base: null p_seq fails closed.
        PrepareArgs prompt_args;
        prompt_args.is_prompt = true;
        prompt_args.cp_size = 1;
        prompt_args.seq_metadata_list = {nullptr};
        expect_fail_closed("prepare_prompt_base null p_seq", [&] { (void)prepare_prompt_base(prompt_args); });

        PrepareArgs decode_args;
        decode_args.is_prompt = false;
        decode_args.seq_metadata_list = {nullptr};
        expect_fail_closed("prepare_decode_base null p_seq", [&] { (void)prepare_decode_base(decode_args); });

        // 1c. negative seqlen_q fails closed.
        auto neg_q_meta = make_meta(&valid_tokens, &valid_compressed, true, {0}, -1, 4);
        prompt_args.seq_metadata_list = {&neg_q_meta};
        expect_fail_closed("prepare_prompt_base negative seqlen_q", [&] { (void)prepare_prompt_base(prompt_args); });

        // 1d. int32_t overflow in total_q fails closed without signed overflow UB.
        auto max_q_meta = make_meta(&valid_tokens, &valid_compressed, true, {0}, std::numeric_limits<int32_t>::max(), 4);
        auto one_q_meta = make_meta(&valid_tokens, &valid_compressed, true, {0}, 1, 4);
        prompt_args.seq_metadata_list = {&max_q_meta, &one_q_meta};
        expect_fail_closed("prepare_prompt_base total_q int32 overflow", [&] { (void)prepare_prompt_base(prompt_args); });

        // 1e. null seq_data fails closed.
        auto null_seq_data_meta = make_meta(&valid_tokens, &valid_compressed, true, {0}, 2, 2);
        null_seq_data_meta.seq_data = nullptr;
        prompt_args.seq_metadata_list = {&null_seq_data_meta};
        expect_fail_closed("prepare_prompt_base null seq_data", [&] { (void)prepare_prompt_base(prompt_args); });

        // 1f. null compressed_seq_data when max_ngram_size > 0 fails closed.
        auto null_comp_meta = make_meta(&valid_tokens, nullptr, true, {0}, 2, 2);
        prompt_args.max_ngram_size = 2;
        prompt_args.seq_metadata_list = {&null_comp_meta};
        expect_fail_closed("prepare_prompt_base null compressed_seq_data", [&] { (void)prepare_prompt_base(prompt_args); });

        // 1g. Positive control: valid prompt with max_ngram_size = 2 and valid block load plan.
        auto ok_meta = make_meta(&valid_tokens, &valid_compressed, true, {3}, 4, 4);
        PrepareArgs ok_args;
        ok_args.is_prompt = true;
        ok_args.block_size = 8;
        ok_args.cp_size = 1;
        ok_args.max_ngram_size = 2;
        ok_args.engram_compressed_pad_token = 0;
        ok_args.image_sentinel = -1;
        ok_args.seq_metadata_list = {&ok_meta};
        py::dict res = prepare_prompt_base(ok_args);
        auto input_ids = res["input_ids"].cast<torch::Tensor>();
        if (input_ids.numel() != 4 || input_ids.data_ptr<int32_t>()[0] != 10 || input_ids.data_ptr<int32_t>()[3] != 40) {
            std::cerr << "prepare_prompt_base positive control input_ids mismatch\n";
            return 1;
        }
        auto ngram = res["ngram_token_ids"].cast<torch::Tensor>();
        if (ngram.numel() != 8 || ngram.data_ptr<int32_t>()[0] != 1 || ngram.data_ptr<int32_t>()[1] != 0) {
            std::cerr << "prepare_prompt_base positive control ngram_token_ids mismatch\n";
            return 1;
        }
        (void)make_paged_block_load_plan(ok_args, 2);
    }

    // === 2. process_output.hpp ===
    {
        // 2a. null seq_metadata with non-nullopt prompt_logprobs fails closed.
        std::vector<SequenceMetadata *> metas = {nullptr};
        std::vector<std::optional<std::vector<double>>> logprobs = {std::vector<double>{-0.5, -0.25}};
        expect_fail_closed("update_prompt_logprobs null seq_metadata", [&] { (void)update_prompt_logprobs(metas, logprobs); });

        // 2b. null seq_metadata with std::nullopt prompt_logprobs skips safely.
        std::vector<std::optional<std::vector<double>>> none_logprobs = {std::nullopt};
        auto skipped = update_prompt_logprobs(metas, none_logprobs);
        if (skipped.size() != 1 || !skipped[0].empty()) {
            std::cerr << "update_prompt_logprobs nullopt skip mismatch\n";
            return 1;
        }

        // 2c. Positive control: valid seq_metadata accumulates prompt_logprobs on last prompt chunk.
        auto ok_meta = make_meta(&valid_tokens, &valid_compressed, true, {0}, 4, 4);
        std::vector<SequenceMetadata *> ok_metas = {&ok_meta};
        auto out = update_prompt_logprobs(ok_metas, logprobs);
        if (out.size() != 1 || out[0].size() != 2 || out[0][0] != -0.5 || out[0][1] != -0.25) {
            std::cerr << "update_prompt_logprobs positive control mismatch\n";
            return 1;
        }
    }

    // === 3. sequence.hpp ===
    {
        // 3a. SequenceData::get_last_token_id() on empty vector fails closed.
        SequenceData empty_data;
        expect_fail_closed("SequenceData::get_last_token_id empty", [&] { (void)empty_data.get_last_token_id(); });
        if (valid_tokens.get_last_token_id() != 40) {
            std::cerr << "SequenceData::get_last_token_id positive control mismatch\n";
            return 1;
        }

        // 3b. Sequence::get_num_blocks() with block_size <= 0 fails closed without SIGFPE.
        Sequence zero_bs_seq = make_sequence({1, 2, 3}, /*block_size=*/0);
        expect_fail_closed("Sequence::get_num_blocks block_size=0", [&] { (void)zero_bs_seq.get_num_blocks(); });

        Sequence neg_bs_seq = make_sequence({1, 2, 3}, /*block_size=*/-4);
        expect_fail_closed("Sequence::get_num_blocks block_size=-4", [&] { (void)neg_bs_seq.get_num_blocks(); });

        Sequence ok_seq = make_sequence({1, 2, 3, 4, 5}, /*block_size=*/4);
        if (ok_seq.get_num_blocks() != 2) {
            std::cerr << "Sequence::get_num_blocks positive control mismatch, got " << ok_seq.get_num_blocks() << "\n";
            return 1;
        }
    }

    // === 4. pybind_sequence.cpp (encode_compressed) ===
    {
        pybind11::module::registered_encode_compressed() = nullptr;
        pybind11::module mod;
        deepinfer::engine::pybind_engine_sequence(mod);
        const auto &encode_compressed = pybind11::module::registered_encode_compressed();
        if (!encode_compressed) {
            std::cerr << "pybind_engine_sequence did not register encode_compressed\n";
            return 1;
        }

        // 4a. n == 0 with empty table returns empty array without calling tokens.data(0) or out.mutable_data(0).
        auto empty_tokens = py::array_t<int32_t, py::array::c_style>::from_vector({});
        auto empty_table = py::array_t<int32_t, py::array::c_style>::from_vector({});
        auto out_empty = encode_compressed(empty_tokens, empty_table, /*sentinel=*/-1);
        if (out_empty.size() != 0 || !out_empty.values().empty()) {
            std::cerr << "encode_compressed(n=0, empty_table) expected empty output\n";
            return 1;
        }

        // 4b. n > 0 with empty lookup_table does not dereference table.data(0) and fills sentinel.
        auto some_tokens = py::array_t<int32_t, py::array::c_style>::from_vector({0, 2, -1});
        auto out_empty_table = encode_compressed(some_tokens, empty_table, /*sentinel=*/99);
        if (out_empty_table.values() != std::vector<int32_t>({99, 99, 99})) {
            std::cerr << "encode_compressed(n>0, empty_table) mismatch\n";
            return 1;
        }

        // 4c. lookup_table.shape(0) > INT32_MAX fails closed.
        constexpr py::ssize_t kTooLargeTable = static_cast<py::ssize_t>(std::numeric_limits<int32_t>::max()) + 1;
        auto huge_table = py::array_t<int32_t, py::array::c_style>::with_synthetic_shape(kTooLargeTable);
        expect_fail_closed("encode_compressed table_len > INT32_MAX", [&] {
            (void)encode_compressed(some_tokens, huge_table, /*sentinel=*/-1);
        });

        // 4d. Positive control with populated lookup_table.
        auto lookup_table = py::array_t<int32_t, py::array::c_style>::from_vector({10, 20});
        auto query_tokens = py::array_t<int32_t, py::array::c_style>::from_vector({0, 1, 2, -5});
        auto out_ok = encode_compressed(query_tokens, lookup_table, /*sentinel=*/-1);
        if (out_ok.values() != std::vector<int32_t>({10, 20, -1, -1})) {
            std::cerr << "encode_compressed positive control mismatch\n";
            return 1;
        }
    }

    return 0;
}
"""


def test_deepinfer_remaining_cpp_boundaries(tmp_path: Path) -> None:
    """Compila as 4 fronteiras C++/pybind11 remanescentes com ASan+UBSan e valida fail-closed.

    Compila `prepare_tensor_input_base.cpp`, `block_load_plan.cpp`, `pybind_sequence.cpp`,
    `process_output.hpp` e `sequence.hpp` reais sob `-std=c++20 -fsanitize=address,undefined`
    validando: `p_seq == nullptr`, `seq_data == nullptr`, `compressed_seq_data == nullptr`
    (quando `max_ngram_size > 0`), `seqlen_q < 0`, overflow `int32_t` em `total_q`,
    `update_prompt_logprobs` com `seq_metadata == nullptr`, `SequenceData::get_last_token_id()`
    em vetor vazio, `Sequence::get_num_blocks()` com `block_size <= 0`, e `encode_compressed`
    com `n == 0`, tabela vazia e `table.shape(0) > INT32_MAX`.
    """
    compiler = _find_cxx_compiler()
    stub_inc = tmp_path / "stubs"
    (stub_inc / "torch").mkdir(parents=True)
    (stub_inc / "pybind11").mkdir(parents=True)

    (stub_inc / "torch" / "extension.h").write_text(_REMAINING_BOUNDARIES_TORCH_EXTENSION_H, encoding="utf-8")
    (stub_inc / "torch" / "types.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")
    (stub_inc / "pybind11" / "pybind11.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")
    (stub_inc / "pybind11" / "numpy.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")

    harness = tmp_path / "remaining_cpp_boundaries_harness.cpp"
    harness.write_text(_REMAINING_BOUNDARIES_HARNESS_CPP, encoding="utf-8")
    binary = tmp_path / "remaining_cpp_boundaries_harness"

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
        "-DDEEPINFER_SPAN_BOUNDS_CHECK=1",
        "-I",
        str(stub_inc),
        "-I",
        str(_CSRC_DIR),
        str(_CSRC_DIR / "engine" / "input_metadata" / "prepare_tensor_input_base.cpp"),
        str(_CSRC_DIR / "engine" / "input_metadata" / "block_load_plan.cpp"),
        str(_CSRC_DIR / "engine" / "pybind_sequence.cpp"),
        str(harness),
        "-o",
        str(binary),
    ]
    res_compile = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res_compile.returncode == 0, f"Falha ao compilar fronteiras C++ remanescentes com ASan/UBSan:\n{res_compile.stderr}"

    res_run = subprocess.run([str(binary)], capture_output=True, text=True, check=False)
    assert res_run.returncode == 0, (
        f"Harness test_deepinfer_remaining_cpp_boundaries (ASan+UBSan) falhou:\nSTDOUT:\n{res_run.stdout}\nSTDERR:\n{res_run.stderr}"
    )


_SEQUENCE_PROCESS_OUTPUT_HARNESS_CPP = r"""
#include <cstdint>
#include <functional>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "engine/input_metadata/prepare_tensor_input.hpp"
#include "engine/process_output.hpp"
#include "engine/sequence.hpp"
#include "engine/zos.hpp"

namespace deepinfer::engine {
void pybind_engine_sequence(pybind11::module &engine);

// Stubs de ligação para símbolos externos declarados por zos.hpp e referenciados por pybind_sequence.cpp.
std::tuple<std::optional<torch::Tensor>, std::optional<torch::Tensor>, std::optional<torch::Tensor>, bool> prepare_zos_inputs(
    const std::vector<::SequenceMetadata *> &, const std::vector<::SequenceMetadata *> &, int64_t, int) {
    return {std::nullopt, std::nullopt, std::nullopt, false};
}

PreparedDecodeZOSInputs prepare_decode_zos_inputs(const ::PrepareArgs &, const std::optional<torch::Tensor> &, bool, int, int) {
    return {};
}
} // namespace deepinfer::engine

static void expect_throws_runtime(const std::string &label, const std::string &substr, const std::function<void()> &fn) {
    bool threw = false;
    std::string msg;
    try {
        fn();
    } catch (const std::runtime_error &e) {
        threw = true;
        msg = e.what();
    }
    if (!threw) {
        std::cerr << "EXPECTED runtime_error for " << label << " but succeeded\n";
        std::exit(1);
    }
    if (!substr.empty() && msg.find(substr) == std::string::npos) {
        std::cerr << "EXPECTED '" << substr << "' in error for " << label << ", got: " << msg << "\n";
        std::exit(1);
    }
}

static Sequence make_seq(std::vector<int> tokens, int block_size) {
    SequenceInit init;
    init.request.request_id = "req-seq-guard";
    init.request.seq_id = 42;
    init.request.arrival_time = 1.0;
    init.input.tokens = SequenceData(std::move(tokens));
    init.input.compressed_tokens = SequenceData(std::vector<int>{});
    init.cache.block_size = block_size;
    init.generation.params = py::object(false);
    init.generation.params.int_attrs_["max_tokens"] = 8;
    init.generation.params.int_attrs_["top_logprobs"] = 0;
    init.generation.params.bool_attrs_["ignore_eos"] = false;
    init.generation.params.bool_attrs_["prompt_logprobs"] = true;
    return Sequence(std::move(init));
}

int main() {
    // 1. SequenceData::get_last_token_id() e Sequence::get_last_token_id() falham fail-closed com token_ids vazio.
    {
        SequenceData empty_data;
        expect_throws_runtime("SequenceData::get_last_token_id() empty", "FAIL_CLOSED", [&] {
            (void)empty_data.get_last_token_id();
        });

        Sequence empty_seq = make_seq({}, 16);
        expect_throws_runtime("Sequence::get_last_token_id() empty", "FAIL_CLOSED", [&] {
            (void)empty_seq.get_last_token_id();
        });

        Sequence non_empty_seq = make_seq({10, 20, 77}, 16);
        if (non_empty_seq.get_last_token_id() != 77) {
            std::cerr << "Sequence::get_last_token_id() positive check failed\n";
            return 1;
        }
    }

    // 2. Sequence::get_num_blocks() falha fail-closed quando cache.block_size <= 0.
    {
        Sequence zero_bs = make_seq({1, 2, 3}, 0);
        expect_throws_runtime("Sequence::get_num_blocks() block_size=0", "FAIL_CLOSED", [&] {
            (void)zero_bs.get_num_blocks();
        });

        Sequence neg_bs = make_seq({1, 2, 3}, -8);
        expect_throws_runtime("Sequence::get_num_blocks() block_size=-8", "FAIL_CLOSED", [&] {
            (void)neg_bs.get_num_blocks();
        });

        Sequence valid_bs = make_seq({1, 2, 3, 4, 5}, 4);
        if (valid_bs.get_num_blocks() != 2) {
            std::cerr << "Sequence::get_num_blocks() positive check failed: got " << valid_bs.get_num_blocks() << "\n";
            return 1;
        }
    }

    // 3. update_prompt_logprobs() falha fail-closed quando seq_metadata == nullptr e prompt_logprobs[i].has_value().
    {
        std::vector<SequenceMetadata *> null_list = {nullptr};
        std::vector<std::optional<std::vector<double>>> present_logprobs = {std::vector<double>{-0.25, -0.5}};
        expect_throws_runtime("update_prompt_logprobs() null seq_metadata with logprobs", "FAIL_CLOSED", [&] {
            (void)update_prompt_logprobs(null_list, present_logprobs);
        });

        // Quando prompt_logprobs[i] == std::nullopt, retorna vetor vazio sem dereferenciar seq_metadata.
        std::vector<std::optional<std::vector<double>>> absent_logprobs = {std::nullopt};
        auto empty_ret = update_prompt_logprobs(null_list, absent_logprobs);
        if (empty_ret.size() != 1 || !empty_ret[0].empty()) {
            std::cerr << "update_prompt_logprobs() nullopt path failed\n";
            return 1;
        }

        // Caminho positivo: acumula logprobs e retorna no último chunk de prompt.
        Sequence seq = make_seq({10, 20, 30}, 16);
        SequenceMetadata meta(&seq, /*is_prompt=*/true, /*seqlen_q=*/3, /*seqlen_k=*/3, std::nullopt, false);
        auto ok_ret = update_prompt_logprobs({&meta}, {std::vector<double>{-0.1, -0.2}});
        if (ok_ret.size() != 1 || ok_ret[0].size() != 2 || ok_ret[0][0] != -0.1 || ok_ret[0][1] != -0.2) {
            std::cerr << "update_prompt_logprobs() positive check failed\n";
            return 1;
        }
    }

    // 4. pybind_sequence.cpp::encode_compressed: retorno antecipado em n == 0 e validação fail-closed de table.shape(0).
    {
        pybind11::module::encode_compressed_fns().clear();
        pybind11::module mod;
        deepinfer::engine::pybind_engine_sequence(mod);
        const auto &fns = pybind11::module::encode_compressed_fns();
        auto it = fns.find("encode_compressed");
        if (it == fns.end()) {
            std::cerr << "pybind_sequence.cpp did not register encode_compressed\n";
            return 1;
        }
        const auto &encode_compressed = it->second;

        py::array_t<int32_t, py::array::c_style> valid_table(std::vector<int32_t>{100, 200, 300}, {3});
        py::array_t<int32_t, py::array::c_style> empty_tokens(std::vector<int32_t>{}, {0});
        py::array_t<int32_t, py::array::c_style> empty_table(std::vector<int32_t>{}, {0});

        // 4a. n == 0 retorna array vazio (0,) sem dereferenciar tokens.data(0), table.data(0) ou out_view.mutable_data(0).
        auto out_empty = encode_compressed(empty_tokens, valid_table, -1);
        if (out_empty.ndim() != 1 || out_empty.shape()[0] != 0) {
            std::cerr << "encode_compressed(n=0) did not return empty 1D array\n";
            return 1;
        }
        auto out_both_empty = encode_compressed(empty_tokens, empty_table, -1);
        if (out_both_empty.ndim() != 1 || out_both_empty.shape()[0] != 0) {
            std::cerr << "encode_compressed(n=0, table_size=0) did not return empty 1D array\n";
            return 1;
        }

        // 4b. n > 0 com table_size == 0 retorna apenas sentinel sem dereferenciar table.data(0).
        py::array_t<int32_t, py::array::c_style> some_tokens(std::vector<int32_t>{0, 1, -2}, {3});
        auto out_empty_tbl = encode_compressed(some_tokens, empty_table, -9);
        if (out_empty_tbl.ndim() != 1 || out_empty_tbl.shape()[0] != 3 ||
            out_empty_tbl.data()[0] != -9 || out_empty_tbl.data()[1] != -9 || out_empty_tbl.data()[2] != -9) {
            std::cerr << "encode_compressed(table_size=0) did not fill sentinel\n";
            return 1;
        }

        // 4c. table.shape(0) negativo ou > INT32_MAX falha fail-closed (mesmo quando n == 0).
        const py::ssize_t over_int32_max = static_cast<py::ssize_t>(std::numeric_limits<int32_t>::max()) + 1;
        auto bad_neg_table = py::array_t<int32_t, py::array::c_style>::make_synthetic_shape({-1});
        auto bad_big_table = py::array_t<int32_t, py::array::c_style>::make_synthetic_shape({over_int32_max});
        auto bad_neg_tokens = py::array_t<int32_t, py::array::c_style>::make_synthetic_shape({-1});

        expect_throws_runtime("encode_compressed table.shape(0) < 0 (n>0)", "FAIL_CLOSED", [&] {
            (void)encode_compressed(some_tokens, bad_neg_table, -1);
        });
        expect_throws_runtime("encode_compressed table.shape(0) > INT32_MAX (n>0)", "FAIL_CLOSED", [&] {
            (void)encode_compressed(some_tokens, bad_big_table, -1);
        });
        expect_throws_runtime("encode_compressed table.shape(0) > INT32_MAX (n==0)", "FAIL_CLOSED", [&] {
            (void)encode_compressed(empty_tokens, bad_big_table, -1);
        });
        expect_throws_runtime("encode_compressed token_ids.shape(0) < 0", "FAIL_CLOSED", [&] {
            (void)encode_compressed(bad_neg_tokens, valid_table, -1);
        });

        // 4d. Caminho positivo: tokens dentro da tabela mapeiam, fora/negativos recebem sentinel.
        py::array_t<int32_t, py::array::c_style> mixed_tokens(std::vector<int32_t>{0, 2, 3, -1, 1}, {5});
        auto out_mixed = encode_compressed(mixed_tokens, valid_table, -7);
        if (out_mixed.ndim() != 1 || out_mixed.shape()[0] != 5 ||
            out_mixed.data()[0] != 100 || out_mixed.data()[1] != 300 || out_mixed.data()[2] != -7 ||
            out_mixed.data()[3] != -7 || out_mixed.data()[4] != 200) {
            std::cerr << "encode_compressed() positive mapping failed\n";
            return 1;
        }
    }

    return 0;
}
"""


def test_sequence_and_process_output_fail_closed(tmp_path: Path) -> None:
    """Compila `sequence.hpp`, `process_output.hpp` e `pybind_sequence.cpp` reais com ASan+UBSan.

    Valida fail-closed:
    - `SequenceData::get_last_token_id()` / `Sequence::get_last_token_id()` com `token_ids` vazio;
    - `Sequence::get_num_blocks()` com `cache.block_size <= 0`;
    - `update_prompt_logprobs()` com `seq_metadata == nullptr`;
    - `encode_compressed()` com `n == 0` (retorno antecipado sem dereferenciar `.data(0)`),
      `table.shape(0) == 0`, `table.shape(0) < 0` e `table.shape(0) > INT32_MAX`.
    """
    compiler = _find_cxx_compiler()
    stub_inc = tmp_path / "stubs"
    (stub_inc / "torch").mkdir(parents=True)
    (stub_inc / "pybind11").mkdir(parents=True)

    (stub_inc / "torch" / "extension.h").write_text(_ENGINE_TORCH_EXTENSION_H, encoding="utf-8")
    (stub_inc / "torch" / "torch.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")
    (stub_inc / "torch" / "types.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")
    (stub_inc / "pybind11" / "pybind11.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")
    (stub_inc / "pybind11" / "numpy.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")

    harness = tmp_path / "sequence_process_output_harness.cpp"
    harness.write_text(_SEQUENCE_PROCESS_OUTPUT_HARNESS_CPP, encoding="utf-8")
    binary = tmp_path / "sequence_process_output_harness"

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
        str(_CSRC_DIR / "engine" / "pybind_sequence.cpp"),
        str(harness),
        "-o",
        str(binary),
    ]
    res_compile = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res_compile.returncode == 0, f"Falha ao compilar sequence.hpp/process_output.hpp/pybind_sequence.cpp:\n{res_compile.stderr}"

    res_run = subprocess.run([str(binary)], capture_output=True, text=True, check=False)
    assert res_run.returncode == 0, (
        f"Harness sequence/process_output/pybind_sequence (ASan+UBSan) falhou:\nSTDOUT:\n{res_run.stdout}\nSTDERR:\n{res_run.stderr}"
    )


_FLOPS_TORCH_EXTENSION_H = r"""
#pragma once

#include <cstdint>
#include <sstream>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace deepinfer_flops_stub {

template <typename... Args>
inline std::string format_check_msg(Args &&...args) {
    std::ostringstream oss;
    (oss << ... << std::forward<Args>(args));
    return oss.str();
}

} // namespace deepinfer_flops_stub

#define TORCH_CHECK(cond, ...)                                                                     \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            throw std::runtime_error(::deepinfer_flops_stub::format_check_msg(__VA_ARGS__));       \
        }                                                                                          \
    } while (0)

#define TORCH_CHECK_GT(a, b) TORCH_CHECK((a) > (b), "FAIL_CLOSED: TORCH_CHECK_GT failed: ", (a), " <= ", (b))

namespace pybind11 {

struct dict;

struct object {
    bool none_ = false;
    std::unordered_map<std::string, int> int_attrs_;
    std::unordered_map<std::string, bool> bool_attrs_;
    std::unordered_map<std::string, std::vector<int>> vec_int_attrs_;
    std::unordered_map<std::string, std::vector<bool>> vec_bool_attrs_;
    std::unordered_map<std::string, object> obj_attrs_;

    int scalar_int_ = 0;
    bool scalar_bool_ = false;
    std::vector<int> vec_int_val_;
    std::vector<bool> vec_bool_val_;
    bool is_dict_ = false;

    object() = default;
    explicit object(bool is_none) : none_(is_none) {}

    bool is_none() const { return none_; }

    object attr(const char *name) const {
        std::string key(name);
        if (auto it = obj_attrs_.find(key); it != obj_attrs_.end()) {
            return it->second;
        }
        object res(false);
        if (auto it = int_attrs_.find(key); it != int_attrs_.end()) {
            res.scalar_int_ = it->second;
            return res;
        }
        if (auto it = bool_attrs_.find(key); it != bool_attrs_.end()) {
            res.scalar_bool_ = it->second;
            return res;
        }
        if (auto it = vec_int_attrs_.find(key); it != vec_int_attrs_.end()) {
            res.vec_int_val_ = it->second;
            return res;
        }
        if (auto it = vec_bool_attrs_.find(key); it != vec_bool_attrs_.end()) {
            res.vec_bool_val_ = it->second;
            return res;
        }
        throw std::runtime_error("missing attribute in stub: " + key);
    }

    template <typename T>
    T cast() const;
};

struct dict : object {
    std::unordered_map<std::string, object> entries_;

    dict() : object(false) { is_dict_ = true; }

    bool empty() const { return entries_.empty(); }

    object operator[](const char *key) const {
        auto it = entries_.find(key);
        if (it == entries_.end()) {
            throw std::runtime_error(std::string("missing dict key in stub: ") + key);
        }
        return it->second;
    }
};

template <typename T>
inline T object::cast() const {
    if constexpr (std::is_same_v<T, int>) {
        return scalar_int_;
    } else if constexpr (std::is_same_v<T, bool>) {
        return scalar_bool_;
    } else if constexpr (std::is_same_v<T, std::vector<int>>) {
        return vec_int_val_;
    } else if constexpr (std::is_same_v<T, std::vector<bool>>) {
        return vec_bool_val_;
    } else if constexpr (std::is_same_v<T, dict>) {
        dict d;
        for (const auto &[k, v] : vec_int_attrs_) {
            object item(false);
            item.vec_int_val_ = v;
            d.entries_[k] = std::move(item);
        }
        return d;
    } else {
        return T{};
    }
}

inline object none() { return object(true); }

} // namespace pybind11

namespace py = pybind11;
"""

_FLOPS_HARNESS_CPP = r"""
#include <cstdlib>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include "engine/flops_estimator.hpp"

static py::object make_valid_metadata(int n_layer = 2, int n_prefill_layer = 1) {
    py::object shared(false);
    shared.vec_int_attrs_["index_candidate_blocks"] = std::vector<int>{4, 0};
    shared.vec_int_attrs_["index_candidate_block_size"] = std::vector<int>{2, 0};
    shared.vec_bool_attrs_["is_kv_source_list"] = std::vector<bool>{true, true};
    shared.vec_bool_attrs_["is_index_source_list"] = std::vector<bool>{true, false};
    shared.vec_bool_attrs_["is_index_k_source_list"] = std::vector<bool>{true, false};

    py::object engram(false);
    engram.vec_int_attrs_["n_embed_per_ngram"] = std::vector<int>{16, 16};
    engram.vec_int_attrs_["engram_layer_ids"] = std::vector<int>{0};

    py::object meta(false);
    meta.int_attrs_["n_layer"] = n_layer;
    meta.int_attrs_["n_prefill_layer"] = n_prefill_layer;
    meta.int_attrs_["n_embed"] = 64;
    meta.int_attrs_["vocab_size"] = 256;
    meta.bool_attrs_["fp8_mlp"] = true;
    meta.int_attrs_["moe_intermediate_size"] = 128;
    meta.int_attrs_["moe_top_k"] = 2;
    meta.int_attrs_["n_shared_experts"] = 1;
    meta.int_attrs_["n_routed_experts"] = 4;
    meta.bool_attrs_["hc_enabled"] = true;
    meta.int_attrs_["hc_mult"] = 2;
    meta.bool_attrs_["hc_shifted"] = false;
    meta.bool_attrs_["engram_fp8_proj"] = true;
    meta.int_attrs_["n_head"] = 4;
    meta.int_attrs_["q_lora_rank"] = 32;
    meta.int_attrs_["q_head_dim"] = 16;
    meta.int_attrs_["o_head_dim"] = 16;
    meta.int_attrs_["n_wv_group"] = 4;
    meta.bool_attrs_["fp8_attn"] = true;
    meta.bool_attrs_["indexer_use_fp4"] = false;
    meta.int_attrs_["window_size"] = 8;

    meta.vec_int_attrs_["kv_compress_ratio_list"] = std::vector<int>{2, 4};
    meta.vec_int_attrs_["topk_tokens"] = std::vector<int>{16, 0};
    meta.vec_int_attrs_["index_attn_num_heads"] = std::vector<int>{2, 2};
    meta.vec_int_attrs_["index_attn_head_dim"] = std::vector<int>{8, 8};
    meta.vec_bool_attrs_["has_packed_kv_list"] = std::vector<bool>{true, true};
    meta.vec_bool_attrs_["use_swa_list"] = std::vector<bool>{true, true};
    meta.vec_bool_attrs_["indexer_use_kproj_list"] = std::vector<bool>{true, false};

    meta.obj_attrs_["shared_layer_metadata"] = shared;
    meta.obj_attrs_["engram_cfg"] = engram;
    return meta;
}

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
    // 1. None metadata / shared_layer_metadata.
    expect_fail_closed("metadata is None", [] { FlopsEstimator est(py::none()); (void)est; });
    {
        auto m = make_valid_metadata();
        m.obj_attrs_["shared_layer_metadata"] = py::none();
        expect_fail_closed("shared_layer_metadata is None", [&] { FlopsEstimator est(m); (void)est; });
    }

    // 2. Layer bounds: n_layer < 0, n_prefill_layer < 0, n_prefill_layer > n_layer.
    {
        auto m = make_valid_metadata(-1, 0);
        expect_fail_closed("n_layer < 0", [&] { FlopsEstimator est(m); (void)est; });
    }
    {
        auto m = make_valid_metadata(2, -1);
        expect_fail_closed("n_prefill_layer < 0", [&] { FlopsEstimator est(m); (void)est; });
    }
    {
        auto m = make_valid_metadata(2, 3);
        expect_fail_closed("n_prefill_layer > n_layer", [&] { FlopsEstimator est(m); (void)est; });
    }

    // 3. Every one of the 12 per-layer metadata vectors shorter than n_layer must fail closed without OOB.
    const std::vector<std::string> meta_int_vecs = {
        "kv_compress_ratio_list", "topk_tokens", "index_attn_num_heads", "index_attn_head_dim"};
    for (const auto &key : meta_int_vecs) {
        auto m = make_valid_metadata(2, 1);
        m.vec_int_attrs_[key].resize(1);
        expect_fail_closed("short metadata." + key, [&] { FlopsEstimator est(m); (void)est; });
    }

    const std::vector<std::string> meta_bool_vecs = {
        "has_packed_kv_list", "use_swa_list", "indexer_use_kproj_list"};
    for (const auto &key : meta_bool_vecs) {
        auto m = make_valid_metadata(2, 1);
        m.vec_bool_attrs_[key].resize(1);
        expect_fail_closed("short metadata." + key, [&] { FlopsEstimator est(m); (void)est; });
    }

    const std::vector<std::string> shared_int_vecs = {
        "index_candidate_blocks", "index_candidate_block_size"};
    for (const auto &key : shared_int_vecs) {
        auto m = make_valid_metadata(2, 1);
        m.obj_attrs_["shared_layer_metadata"].vec_int_attrs_[key].resize(1);
        expect_fail_closed("short shared_layer_metadata." + key, [&] { FlopsEstimator est(m); (void)est; });
    }

    const std::vector<std::string> shared_bool_vecs = {
        "is_kv_source_list", "is_index_source_list", "is_index_k_source_list"};
    for (const auto &key : shared_bool_vecs) {
        auto m = make_valid_metadata(2, 1);
        m.obj_attrs_["shared_layer_metadata"].vec_bool_attrs_[key].resize(1);
        expect_fail_closed("short shared_layer_metadata." + key, [&] { FlopsEstimator est(m); (void)est; });
    }

    // 4. ratio <= 0 when packed[i] is true.
    for (int bad_ratio : {0, -2}) {
        auto m = make_valid_metadata(2, 1);
        m.vec_int_attrs_["kv_compress_ratio_list"][0] = bad_ratio;
        expect_fail_closed("packed ratio=" + std::to_string(bad_ratio), [&] { FlopsEstimator est(m); (void)est; });
    }

    // 5. ratio == 0 with local_index == true (packed[i] == false):
    //    (a) kproj_coefs[ratio] path, (b) candidate_blocks > 0 path, (c) uncapped local_index path.
    {
        auto m = make_valid_metadata(2, 1);
        m.vec_bool_attrs_["has_packed_kv_list"][0] = false;
        expect_fail_closed("local_index with packed=false (kproj+candidate_blocks)", [&] {
            FlopsEstimator est(m);
            (void)est.calc_flops(4, 12, true, 12, 0);
        });
    }
    {
        auto m = make_valid_metadata(2, 1);
        m.vec_bool_attrs_["has_packed_kv_list"][0] = false;
        m.obj_attrs_["shared_layer_metadata"].vec_bool_attrs_["is_index_k_source_list"][0] = false;
        expect_fail_closed("local_index with packed=false (candidate_blocks)", [&] {
            FlopsEstimator est(m);
            (void)est.calc_flops(4, 12, true, 12, 0);
        });
    }
    {
        auto m = make_valid_metadata(2, 1);
        m.vec_bool_attrs_["has_packed_kv_list"][0] = false;
        m.obj_attrs_["shared_layer_metadata"].vec_bool_attrs_["is_index_k_source_list"][0] = false;
        m.obj_attrs_["shared_layer_metadata"].vec_int_attrs_["index_candidate_blocks"][0] = 0;
        m.obj_attrs_["shared_layer_metadata"].vec_int_attrs_["index_candidate_block_size"][0] = 0;
        expect_fail_closed("local_index with packed=false (uncapped add_pairs)", [&] {
            FlopsEstimator est(m);
            (void)est.calc_flops(4, 12, true, 12, 0);
        });
    }

    // 6. candidate_sizes[i] <= 0 when candidate_blocks[i] > 0 (both local_index true and false).
    for (int bad_size : {0, -4}) {
        auto m = make_valid_metadata(2, 1);
        m.obj_attrs_["shared_layer_metadata"].vec_int_attrs_["index_candidate_block_size"][0] = bad_size;
        expect_fail_closed("local_index candidate_size=" + std::to_string(bad_size), [&] {
            FlopsEstimator est(m);
            (void)est.calc_flops(4, 12, true, 12, 0);
        });

        auto m2 = make_valid_metadata(2, 1);
        m2.obj_attrs_["shared_layer_metadata"].vec_int_attrs_["index_candidate_blocks"][1] = 2;
        m2.obj_attrs_["shared_layer_metadata"].vec_int_attrs_["index_candidate_block_size"][1] = bad_size;
        expect_fail_closed("non-local_index candidate_size=" + std::to_string(bad_size), [&] {
            FlopsEstimator est(m2);
            (void)est;
        });
    }

    // 7. Positive controls: valid 2-layer metadata across off/mask/compact and prefill/decode, plus n_layer == 0.
    {
        auto m = make_valid_metadata(2, 1);
        FlopsEstimator est_off(m, "off", 2);
        FlopsEstimator est_mask(m, "mask", 2);
        FlopsEstimator est_compact(m, "compact", 2);

        const auto [attn_off, total_off] = est_off.calc_flops(4, 12, true, 12, 0);
        const auto [attn_mask, total_mask] = est_mask.calc_flops(4, 12, true, 12, 0);
        const auto [attn_compact, total_compact] = est_compact.calc_flops(4, 12, true, 12, 0);
        const auto [attn_dec, total_dec] = est_compact.calc_flops(2, 14, false, 14, 0);

        if (attn_off <= 0 || total_off <= attn_off) {
            std::cerr << "positive prefill off returned invalid FLOPs\n";
            return 1;
        }
        if (attn_mask <= 0 || total_mask <= attn_mask || attn_mask > attn_off) {
            std::cerr << "positive prefill mask returned invalid FLOPs\n";
            return 1;
        }
        if (attn_compact <= 0 || total_compact <= attn_compact || total_compact > total_off) {
            std::cerr << "positive prefill compact returned invalid FLOPs\n";
            return 1;
        }
        if (attn_dec <= 0 || total_dec <= attn_dec) {
            std::cerr << "positive decode returned invalid FLOPs\n";
            return 1;
        }
    }
    {
        auto m_zero = make_valid_metadata(0, 0);
        FlopsEstimator est_zero(m_zero, "off", 0);
        const auto [attn_z, total_z] = est_zero.calc_flops(1, 1, true, 1, 0);
        if (attn_z != 0 || total_z <= 0) {
            std::cerr << "positive n_layer=0 returned unexpected FLOPs\n";
            return 1;
        }
    }

    return 0;
}
"""


def test_flops_estimator_metadata_bounds_and_zero_ratio(tmp_path: Path) -> None:
    """Compila `csrc/engine/flops_estimator.hpp` real com `-fsanitize=address,undefined`.

    Valida rejeição fail-closed para vetor mais curto que `n_layer`, `n_prefill_layer > n_layer`,
    `ratio == 0` com `local_index == true`, `candidate_sizes[i] == 0` e controle positivo.
    """
    compiler = _find_cxx_compiler()
    stub_inc = tmp_path / "stubs"
    (stub_inc / "torch").mkdir(parents=True)
    (stub_inc / "pybind11").mkdir(parents=True)

    (stub_inc / "torch" / "extension.h").write_text(_FLOPS_TORCH_EXTENSION_H, encoding="utf-8")
    (stub_inc / "pybind11" / "pybind11.h").write_text("#pragma once\n#include <torch/extension.h>\n", encoding="utf-8")

    harness = tmp_path / "flops_estimator_harness.cpp"
    harness.write_text(_FLOPS_HARNESS_CPP, encoding="utf-8")
    binary = tmp_path / "flops_estimator_harness"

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
        "-I",
        str(stub_inc),
        "-I",
        str(_CSRC_DIR),
        str(harness),
        "-o",
        str(binary),
    ]
    res_compile = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res_compile.returncode == 0, f"Falha ao compilar flops_estimator.hpp com ASAN/UBSAN:\n{res_compile.stderr}"

    res_run = subprocess.run([str(binary)], capture_output=True, text=True, check=False)
    assert res_run.returncode == 0, f"Harness FlopsEstimator ASAN/UBSAN falhou:\nSTDOUT:\n{res_run.stdout}\nSTDERR:\n{res_run.stderr}"
