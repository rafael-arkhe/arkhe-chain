#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <span>
#include <type_traits>
#include <utility>
#include <vector>

#include <torch/extension.h>

#if defined(__has_include)
#if __has_include(<pybind11/numpy.h>)
#include <pybind11/numpy.h>
#define DEEPINFER_HAS_PYBIND11_NUMPY 1
#else
#define DEEPINFER_HAS_PYBIND11_NUMPY 0
#endif
#else
#define DEEPINFER_HAS_PYBIND11_NUMPY 0
#endif

#ifndef DEEPINFER_SPAN_BOUNDS_CHECK
#if !defined(NDEBUG) || defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_UNDEFINED__)
#define DEEPINFER_SPAN_BOUNDS_CHECK 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(undefined_behavior_sanitizer)
#define DEEPINFER_SPAN_BOUNDS_CHECK 1
#else
#define DEEPINFER_SPAN_BOUNDS_CHECK 0
#endif
#else
#define DEEPINFER_SPAN_BOUNDS_CHECK 0
#endif
#endif

namespace c10 {
template <typename T>
struct CppTypeToScalarType;
} // namespace c10

namespace deepinfer {

inline constexpr size_t kDefaultPageSize = 4096;
inline constexpr size_t kDefaultMaxAllocBytes = std::numeric_limits<size_t>::max() - (kDefaultPageSize - 1);

/// Fail-closed page-size rounding with arithmetic overflow protection.
/// Preconditions:
/// - page_size > 0
/// - sz > 0
/// - sz <= min(max_bytes, SIZE_MAX - (page_size - 1))
inline size_t checked_round_up_page_size(size_t sz, size_t page_size, size_t max_bytes) {
    TORCH_CHECK(page_size > 0, "FAIL_CLOSED: checked_round_up_page_size requires page_size > 0, got ", page_size);
    TORCH_CHECK(sz > 0, "FAIL_CLOSED: round_up_page_size requires sz > 0, got ", sz);
    const size_t overflow_limit = std::numeric_limits<size_t>::max() - (page_size - 1);
    const size_t effective_max = std::min(max_bytes, overflow_limit);
    TORCH_CHECK(sz <= effective_max, "FAIL_CLOSED: round_up_page_size overflow for sz=", sz, " (max=", effective_max, ")");
    return ((sz + page_size - 1) / page_size) * page_size;
}

/// Fail-closed bounds-checked indexing into a sequence block table.
/// Preconditions:
/// - 0 <= index < block_table.size()
inline int32_t checked_block_table_at(const std::vector<int> &block_table, int64_t index, const char *name = "block_table") {
    TORCH_CHECK(index >= 0 && static_cast<size_t>(index) < block_table.size(), "FAIL_CLOSED: ", name,
        " index out of bounds: index=", index, ", size=", block_table.size());
    return static_cast<int32_t>(block_table[static_cast<size_t>(index)]);
}

/// Fail-closed signed 32-bit integer addition with overflow/underflow protection.
inline int32_t checked_add_i32(int32_t a, int32_t b, const char *name = "int32_t") {
    const int64_t sum = static_cast<int64_t>(a) + static_cast<int64_t>(b);
    TORCH_CHECK(sum >= std::numeric_limits<int32_t>::min() && sum <= std::numeric_limits<int32_t>::max(), "FAIL_CLOSED: ", name,
        " int32_t addition overflow: ", a, " + ", b);
    return static_cast<int32_t>(sum);
}

/// Validates that a caller-supplied output tensor is defined, on CPU, contiguous,
/// and matches the expected shape and dtype before any raw pointer write.
/// Fails closed with TORCH_CHECK on any violation.
template <typename TensorT, typename SizeRefT, typename ScalarTypeT>
inline void validate_cpu_contiguous_out(const TensorT &tensor, const SizeRefT &expected_size, ScalarTypeT expected_dtype) {
    TORCH_CHECK(tensor.defined(), "FAIL_CLOSED: out tensor must be defined");
    TORCH_CHECK(tensor.device().is_cpu(), "FAIL_CLOSED: out tensor must be on CPU, got device=", tensor.device());
    TORCH_CHECK(tensor.is_contiguous(), "FAIL_CLOSED: out tensor must be contiguous");
    TORCH_CHECK(tensor.sizes() == expected_size, "FAIL_CLOSED: ret.sizes()=", tensor.sizes(), " vs expected size=", expected_size);
    TORCH_CHECK(tensor.scalar_type() == expected_dtype, "FAIL_CLOSED: ret.scalar_type()=", tensor.scalar_type(),
        " vs expected dtype=", expected_dtype);
}

/// Validates that a CPU or device tensor is defined, contiguous, has at least `min_dim`
/// dimensions, and (when `min_dim >= 1`) has `size(0) > 0` before raw pointer arithmetic.
template <typename TensorT>
inline void validate_contiguous_device_tensor(const TensorT &tensor, const char *name = "tensor", int64_t min_dim = 1) {
    TORCH_CHECK(tensor.defined(), "FAIL_CLOSED: ", name, " must be defined");
    TORCH_CHECK(tensor.is_contiguous(), "FAIL_CLOSED: ", name, " must be contiguous");
    TORCH_CHECK(tensor.dim() >= min_dim, "FAIL_CLOSED: ", name, " must have at least ", min_dim, " dimension(s), got dim=", tensor.dim());
    if (min_dim >= 1) {
        TORCH_CHECK(tensor.size(0) > 0, "FAIL_CLOSED: ", name, " must have size(0) > 0, got ", tensor.size(0));
    }
}

/// Validates that `tensor` is defined, contiguous, has `dim() >= 1`, and that `index`
/// lies within `[0, tensor.size(0))`.
template <typename TensorT>
inline void validate_contiguous_tensor_bounds(
    const TensorT &tensor, int64_t index, const char *name = "tensor", const char *index_name = "index") {
    validate_contiguous_device_tensor(tensor, name, /*min_dim=*/1);
    const int64_t dim0 = tensor.size(0);
    TORCH_CHECK(index >= 0 && index < dim0, "FAIL_CLOSED: ", name, " ", index_name, " out of bounds: ", index_name, "=", index,
        ", size(0)=", dim0);
}

/// Validates that `tensor` is defined, contiguous, has `dim() >= 1`, and that both
/// `src` and `dst` lie within `[0, tensor.size(0))`.
template <typename TensorT>
inline void validate_contiguous_tensor_bounds(const TensorT &tensor, int64_t src, int64_t dst, const char *name = "tensor") {
    validate_contiguous_device_tensor(tensor, name, /*min_dim=*/1);
    const int64_t dim0 = tensor.size(0);
    TORCH_CHECK(src >= 0 && src < dim0, "FAIL_CLOSED: ", name, " src out of bounds: src=", src, ", size(0)=", dim0);
    TORCH_CHECK(dst >= 0 && dst < dim0, "FAIL_CLOSED: ", name, " dst out of bounds: dst=", dst, ", size(0)=", dim0);
}

/// Zero-overhead (in release) typed view over a validated contiguous CPU tensor.
/// Always validates defined(), device().is_cpu(), is_contiguous(), and scalar_type()
/// upon construction; supports both mutable `T` and read-only `const T`.
template <typename T>
class ContiguousCpuSpan {
public:
    using value_type = std::remove_const_t<T>;

    ContiguousCpuSpan() noexcept = default;

    template <typename TensorT, typename U = T, std::enable_if_t<!std::is_const_v<U>, int> = 0>
    explicit ContiguousCpuSpan(TensorT &tensor) {
        init_from_tensor(tensor);
    }

    template <typename TensorT, typename U = T, std::enable_if_t<std::is_const_v<U>, int> = 0>
    explicit ContiguousCpuSpan(const TensorT &tensor) {
        init_from_tensor(tensor);
    }

    template <typename TensorT, typename U = T, std::enable_if_t<!std::is_const_v<U>, int> = 0>
    static ContiguousCpuSpan from_tensor(TensorT &tensor) {
        return ContiguousCpuSpan(tensor);
    }

    template <typename TensorT, typename U = T, std::enable_if_t<std::is_const_v<U>, int> = 0>
    static ContiguousCpuSpan from_tensor(const TensorT &tensor) {
        return ContiguousCpuSpan(tensor);
    }

    template <typename TensorT, typename U = T, std::enable_if_t<!std::is_const_v<U>, int> = 0>
    static ContiguousCpuSpan from_tensor(TensorT &tensor, size_t min_numel, const char *name = "tensor") {
        auto view = ContiguousCpuSpan(tensor);
        TORCH_CHECK(view.size() >= min_numel, "FAIL_CLOSED: ", name, " numel too small: got ", view.size(), ", expected >= ", min_numel);
        return view;
    }

    template <typename TensorT, typename U = T, std::enable_if_t<std::is_const_v<U>, int> = 0>
    static ContiguousCpuSpan from_tensor(const TensorT &tensor, size_t min_numel, const char *name = "tensor") {
        auto view = ContiguousCpuSpan(tensor);
        TORCH_CHECK(view.size() >= min_numel, "FAIL_CLOSED: ", name, " numel too small: got ", view.size(), ", expected >= ", min_numel);
        return view;
    }

    T &operator[](size_t index) const {
#if DEEPINFER_SPAN_BOUNDS_CHECK
        TORCH_CHECK(index < span_.size(), "FAIL_CLOSED: ContiguousCpuSpan index out of bounds: index=", index, ", size=", span_.size());
#endif
        return span_[index];
    }

    T &at(size_t index) const {
        TORCH_CHECK(index < span_.size(), "FAIL_CLOSED: ContiguousCpuSpan index out of bounds: index=", index, ", size=", span_.size());
        return span_[index];
    }

    ContiguousCpuSpan subspan(size_t offset, size_t count) const {
#if DEEPINFER_SPAN_BOUNDS_CHECK
        TORCH_CHECK(offset <= span_.size() && count <= span_.size() - offset, "FAIL_CLOSED: ContiguousCpuSpan subspan out of bounds: offset=",
            offset, ", count=", count, ", size=", span_.size());
#endif
        return ContiguousCpuSpan(span_.subspan(offset, count));
    }

    ContiguousCpuSpan row(size_t row_idx, size_t row_width) const {
#if DEEPINFER_SPAN_BOUNDS_CHECK
        TORCH_CHECK(row_width == 0 || row_idx <= span_.size() / row_width,
            "FAIL_CLOSED: ContiguousCpuSpan row offset overflow: row_idx=", row_idx, ", row_width=", row_width, ", size=", span_.size());
#endif
        return subspan(row_idx * row_width, row_width);
    }

    template <typename U = T, std::enable_if_t<!std::is_const_v<U>, int> = 0>
    void copy_from(size_t offset, std::span<const value_type> src) const {
        TORCH_CHECK(offset <= span_.size() && src.size() <= span_.size() - offset,
            "FAIL_CLOSED: ContiguousCpuSpan copy_from out of bounds: offset=", offset, ", count=", src.size(), ", size=", span_.size());
        if (!src.empty()) {
            std::copy(src.begin(), src.end(), span_.begin() + static_cast<std::ptrdiff_t>(offset));
        }
    }

    template <typename U = T, std::enable_if_t<!std::is_const_v<U>, int> = 0>
    void fill(const value_type &value) const {
        std::fill(span_.begin(), span_.end(), value);
    }

    std::span<T> span() const noexcept { return span_; }
    size_t size() const noexcept { return span_.size(); }
    bool empty() const noexcept { return span_.empty(); }
    T *data() const noexcept { return span_.data(); }
    T *begin() const noexcept { return span_.data(); }
    T *end() const noexcept { return span_.data() + span_.size(); }

private:
    template <typename TensorT>
    void init_from_tensor(TensorT &tensor) {
        TORCH_CHECK(tensor.defined(), "FAIL_CLOSED: ContiguousCpuSpan requires a defined tensor");
        TORCH_CHECK(tensor.device().is_cpu(), "FAIL_CLOSED: ContiguousCpuSpan requires a CPU tensor, got device=", tensor.device());
        TORCH_CHECK(tensor.is_contiguous(), "FAIL_CLOSED: ContiguousCpuSpan requires a contiguous tensor");
        TORCH_CHECK(tensor.scalar_type() == c10::CppTypeToScalarType<value_type>::value,
            "FAIL_CLOSED: ContiguousCpuSpan dtype mismatch: got ", tensor.scalar_type(), ", expected ",
            c10::CppTypeToScalarType<value_type>::value);
        const int64_t n = tensor.numel();
        TORCH_CHECK(n >= 0, "FAIL_CLOSED: ContiguousCpuSpan requires non-negative numel, got ", n);
        if constexpr (std::is_const_v<T>) {
            span_ = std::span<T>(n > 0 ? tensor.template data_ptr<value_type>() : nullptr, static_cast<size_t>(n));
        } else {
            span_ = std::span<T>(n > 0 ? tensor.template mutable_data_ptr<value_type>() : nullptr, static_cast<size_t>(n));
        }
    }

    explicit ContiguousCpuSpan(std::span<T> span) noexcept : span_(span) {}

    std::span<T> span_{};
};

#if DEEPINFER_HAS_PYBIND11_NUMPY
/// Validates that a pybind11 array is 1D, C-contiguous, has matching itemsize and size,
/// and (when non-empty) has a non-null data pointer. Fails closed with TORCH_CHECK on any violation.
template <typename T, typename ArrayT>
inline std::span<const T> validate_1d_c_contiguous_array(const ArrayT &arr, const char *name = "array") {
    TORCH_CHECK(static_cast<bool>(arr), "FAIL_CLOSED: ", name, " must be a valid 1D C-contiguous array");
    const pybind11::buffer_info info = arr.request();
    TORCH_CHECK(info.ndim == 1, "FAIL_CLOSED: ", name, " must be 1D, got ndim=", info.ndim);
    TORCH_CHECK(info.size >= 0 && static_cast<size_t>(info.size) == static_cast<size_t>(arr.size()),
        "FAIL_CLOSED: ", name, " buffer size mismatch: request().size=", info.size, ", array.size=", arr.size());
    TORCH_CHECK(info.itemsize == static_cast<pybind11::ssize_t>(sizeof(T)),
        "FAIL_CLOSED: ", name, " itemsize mismatch: got ", info.itemsize, ", expected ", sizeof(T));
    if (info.size > 0) {
        TORCH_CHECK(info.ptr != nullptr, "FAIL_CLOSED: ", name, " buffer ptr is null");
        TORCH_CHECK(info.strides.size() == 1 && info.strides[0] == static_cast<pybind11::ssize_t>(sizeof(T)),
            "FAIL_CLOSED: ", name, " must be C-contiguous (expected stride=", sizeof(T), ", got ",
            info.strides.empty() ? pybind11::ssize_t{-1} : info.strides[0], ")");
    }
    return std::span<const T>(info.size > 0 ? static_cast<const T *>(info.ptr) : nullptr, static_cast<size_t>(info.size));
}

/// Converts a Python object into a validated 1D C-contiguous `py::array_t<T, c_style | forcecast>`
/// fail-closed before raw buffer access.
template <typename T>
inline pybind11::array_t<T, pybind11::array::c_style | pybind11::array::forcecast> ensure_1d_c_contiguous_array(
    const pybind11::object &obj, const char *name = "array") {
    auto arr = pybind11::array_t<T, pybind11::array::c_style | pybind11::array::forcecast>::ensure(obj);
    (void)validate_1d_c_contiguous_array<T>(arr, name);
    return arr;
}

/// Transfers ownership of `std::vector<T>` into a 1D C-contiguous `py::array_t<T>` whose
/// capsule deleter frees the vector when NumPy releases the array (zero-copy, no static buffer).
template <typename T>
inline pybind11::array_t<T> make_owned_py_array(std::vector<T> &&vec) {
    auto owner = std::make_unique<std::vector<T>>(std::move(vec));
    const pybind11::ssize_t count = static_cast<pybind11::ssize_t>(owner->size());
    T *data_ptr = owner->empty() ? nullptr : owner->data();
    pybind11::capsule deleter(owner.get(), [](void *p) { delete static_cast<std::vector<T> *>(p); });
    owner.release();
    return pybind11::array_t<T>({count}, {static_cast<pybind11::ssize_t>(sizeof(T))}, data_ptr, std::move(deleter));
}

/// Transfers ownership of `std::vector<T>` into a 2D C-contiguous `py::array_t<T>` of shape
/// `[rows, cols]` whose capsule deleter frees the vector when NumPy releases the array.
template <typename T>
inline pybind11::array_t<T> make_owned_py_array(std::vector<T> &&vec, pybind11::ssize_t rows, pybind11::ssize_t cols) {
    TORCH_CHECK(rows >= 0 && cols >= 0, "FAIL_CLOSED: make_owned_py_array requires non-negative shape, got [", rows, ", ", cols, "]");
    constexpr pybind11::ssize_t kItemSize = static_cast<pybind11::ssize_t>(sizeof(T));
    TORCH_CHECK(cols <= std::numeric_limits<pybind11::ssize_t>::max() / kItemSize,
        "FAIL_CLOSED: make_owned_py_array row stride overflow for cols=", cols);
    const bool size_ok = (cols == 0)
                             ? vec.empty()
                             : (static_cast<size_t>(rows) <= vec.size() / static_cast<size_t>(cols) &&
                                   static_cast<size_t>(rows) * static_cast<size_t>(cols) == vec.size());
    TORCH_CHECK(size_ok, "FAIL_CLOSED: make_owned_py_array 2D shape [", rows, ", ", cols, "] mismatches vec.size()=", vec.size());
    auto owner = std::make_unique<std::vector<T>>(std::move(vec));
    T *data_ptr = owner->empty() ? nullptr : owner->data();
    pybind11::capsule deleter(owner.get(), [](void *p) { delete static_cast<std::vector<T> *>(p); });
    owner.release();
    return pybind11::array_t<T>({rows, cols}, {cols * kItemSize, kItemSize}, data_ptr, std::move(deleter));
}
#endif

} // namespace deepinfer

using deepinfer::checked_add_i32;
using deepinfer::checked_block_table_at;
using deepinfer::checked_round_up_page_size;
using deepinfer::ContiguousCpuSpan;
#if DEEPINFER_HAS_PYBIND11_NUMPY
using deepinfer::ensure_1d_c_contiguous_array;
using deepinfer::make_owned_py_array;
using deepinfer::validate_1d_c_contiguous_array;
#endif
using deepinfer::validate_contiguous_device_tensor;
using deepinfer::validate_contiguous_tensor_bounds;
using deepinfer::validate_cpu_contiguous_out;
