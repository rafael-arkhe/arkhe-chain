#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <type_traits>

#include <torch/extension.h>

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

} // namespace deepinfer

using deepinfer::checked_round_up_page_size;
using deepinfer::ContiguousCpuSpan;
using deepinfer::validate_contiguous_device_tensor;
using deepinfer::validate_contiguous_tensor_bounds;
using deepinfer::validate_cpu_contiguous_out;
