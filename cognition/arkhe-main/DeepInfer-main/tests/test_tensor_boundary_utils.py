"""Testes de consumidor/integração fail-closed para os contratos de fronteira de tensores do DeepInfer.

Compila os headers e fontes C++20 reais (`csrc/tensor_boundary_utils.hpp`, `csrc/engine/outputs.hpp`,
`csrc/engine/scheduler.hpp`, `csrc/asc_utils.cpp`) contra stubs mínimos de Torch/pybind11/ACL para
validar em hosts somente CPU que:
- `build_request_outputs` rejeita tensores não-contíguos (strided/transposed), `dtype` incompatível,
  tensores CUDA onde CPU é exigido e tamanhos insuficientes;
- `Scheduler::process_outputs` rejeita `accepted_token_ids`/`output_token_ids` não-contíguos, CUDA,
  `dtype` incompatível e `num_output_tokens > scheduled_seqs.size()`;
- `Scheduler::fork_seq` exige `py::array_t<int32_t, c_style | forcecast>` 1D, rejeita arrays 2D ou
  buffers inválidos/nulos e copia com segurança arrays strided 1D após materialização C-contiguous;
- `clone_and_zero_states_and_blocks` rejeita `states`/`blocks` não-contíguos e `src`/`dst` fora de
  `[0, size(0))` antes de invocar `cuda_copy_async`;
- `asc_utils.cpp::checked_round_up_page_size` e `alloc_tensor` rejeitam `0`, `SIZE_MAX - 1`,
  `SIZE_MAX` e `kMaxAllocBytes + 1` sem wrap-around nem chamada a `aclrtMalloc`.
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
    template <typename F>
    explicit capsule(F &&) {}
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
        if constexpr (std::is_same_v<T, bool>) {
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
    tuple() : object(false) {}
};

template <typename... Args>
inline tuple make_tuple(Args &&...) {
    return tuple{};
}

struct iterable : object {
    std::vector<object> items;
    auto begin() { return items.begin(); }
    auto end() { return items.end(); }
};

template <typename T>
inline object cast(T *, return_value_policy) {
    return object(false);
}

template <typename T, int ExtraFlags = 0>
class array_t : public object {
public:
    array_t() : object(false) {}
    array_t(size_t n, const T *src) : object(false), data_(src, src + n), shape_{static_cast<ssize_t>(n)}, valid_(true) {}
    explicit array_t(std::vector<T> data, std::vector<ssize_t> shape)
        : object(false), data_(std::move(data)), shape_(std::move(shape)), valid_(true) {}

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
            out.has_custom_info_ = false;
        } else {
            out.shape_ = obj.buf_info_.shape;
        }
        return out;
    }

    explicit operator bool() const { return valid_; }

    const T *data() const { return data_.data(); }
    T *mutable_data() { return data_.data(); }
    ssize_t size() const {
        if (has_custom_info_) {
            ssize_t total = 1;
            for (ssize_t d : shape_) total *= d;
            return shape_.empty() ? 0 : total;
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
        info.ptr = data_.empty() ? nullptr : const_cast<T *>(data_.data());
        info.itemsize = static_cast<ssize_t>(sizeof(T));
        info.size = static_cast<ssize_t>(data_.size());
        info.ndim = static_cast<ssize_t>(shape_.size());
        info.shape = shape_;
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
        return Unchecked<Dims>{data_.data(), shape_};
    }

private:
    std::vector<T> data_;
    std::vector<ssize_t> shape_{0};
    bool valid_ = true;
    bool has_custom_info_ = false;
    buffer_info custom_info_{};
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
#include "tensor_boundary_utils.hpp"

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

    // 6. Positive control: valid contiguous CPU tensors succeed.
    auto out_ptrs = build_request_outputs(sched_out, 64, valid_ids, valid_lps, c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt,
        c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt, c10::nullopt, pushed, prompt_lp, &pool);
    if (out_ptrs.size() != 1) {
        std::cerr << "positive build_request_outputs returned unexpected count: " << out_ptrs.size() << "\n";
        return 1;
    }
    auto *ro = reinterpret_cast<RequestOutput *>(out_ptrs.data()[0]);
    if (ro->token_id != 42) {
        std::cerr << "positive build_request_outputs token_id mismatch: " << ro->token_id << "\n";
        return 1;
    }
    pool.release(out_ptrs);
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

    // 5. Positive control: valid contiguous tensors with in-bounds (src, dst) invoke cuda_copy_async.
    (void)clone_and_zero_states_and_blocks(states_ok, blocks_ok, valid_pair, valid_pair, empty_zero);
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
    return 0;
}

int main() {
    if (test_build_request_outputs_boundaries() != 0) return 1;
    if (test_scheduler_process_outputs_and_fork_seq_boundaries() != 0) return 1;
    if (test_clone_and_zero_states_and_blocks_boundaries() != 0) return 1;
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
