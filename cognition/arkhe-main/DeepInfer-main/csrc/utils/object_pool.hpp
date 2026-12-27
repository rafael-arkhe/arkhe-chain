#pragma once

#include <torch/extension.h>

#include <memory>
#include <type_traits>
#include <unordered_set>
#include <utility>
#include <vector>

namespace deepinfer {

namespace py = pybind11;

struct EnableObjectPool {
    bool allocated_from_object_pool_;
    EnableObjectPool(bool allocated_from_object_pool) : allocated_from_object_pool_(allocated_from_object_pool) {}
};

template <typename T> class ObjectPoolPyObject {
    static_assert(std::is_base_of_v<EnableObjectPool, T>);

public:
    template <typename... Args> py::object allocate(Args &&...args) {
        if (objects_.empty()) {
            auto *raw = new T(std::forward<Args>(args)..., true);
            auto obj = py::cast(raw, py::return_value_policy::reference);
            in_use_.insert(raw);
            return obj;
        } else {
            auto p = std::move(objects_.back());
            objects_.pop_back();
            auto *ptr = p.template cast<T *>();
            TORCH_CHECK(ptr != nullptr, "FAIL_CLOSED: ObjectPoolPyObject free-list contains null pointer");
            TORCH_CHECK(in_use_.find(ptr) == in_use_.end(), "FAIL_CLOSED: ObjectPoolPyObject slot already in use");
            freed_.erase(ptr);
            new (ptr) T(std::forward<Args>(args)..., true);
            in_use_.insert(ptr);
            return p;
        }
    }

    void release(py::iterable objs) {
        for (auto &&obj : objs) {
            auto *p = obj.template cast<T *>();
            TORCH_CHECK(p != nullptr, "FAIL_CLOSED: ObjectPoolPyObject::release received null object");
            auto it = in_use_.find(p);
            if (it != in_use_.end()) {
                in_use_.erase(it);
                std::destroy_at(p);
                freed_.insert(p);
                objects_.emplace_back(obj.template cast<py::object>());
                continue;
            }
            TORCH_CHECK(freed_.find(p) == freed_.end(), "FAIL_CLOSED: ObjectPoolPyObject::release double-free detected");
            TORCH_CHECK(!p->allocated_from_object_pool_, "FAIL_CLOSED: ObjectPoolPyObject::release foreign pooled object");
        }
    }

    size_t live_count() const noexcept { return in_use_.size(); }

private:
    std::vector<py::object> objects_;
    std::unordered_set<const T *> in_use_;
    std::unordered_set<const T *> freed_;
};

} // namespace deepinfer
