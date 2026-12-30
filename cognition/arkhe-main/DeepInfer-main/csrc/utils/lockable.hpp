#pragma once

#include <chrono>
#include <mutex>

#include <torch/extension.h>

namespace deepinfer {

class Lockable {
public:
    static constexpr std::chrono::milliseconds kDefaultLockTimeout{20000};

    explicit Lockable(std::chrono::milliseconds lock_timeout = kDefaultLockTimeout)
        : lock_timeout_(lock_timeout) {
        TORCH_CHECK(lock_timeout_ >= std::chrono::milliseconds::zero(),
            "FAIL_CLOSED: lock_timeout negativo em Lockable: ", lock_timeout_.count());
    }

    Lockable(const Lockable &) = delete;
    Lockable &operator=(const Lockable &) = delete;
    Lockable(Lockable &&) = delete;
    Lockable &operator=(Lockable &&) = delete;

    void set_lock_timeout(std::chrono::milliseconds timeout) {
        TORCH_CHECK(timeout >= std::chrono::milliseconds::zero(),
            "FAIL_CLOSED: lock_timeout negativo em Lockable: ", timeout.count());
        lock_timeout_ = timeout;
    }

    std::chrono::milliseconds lock_timeout() const noexcept { return lock_timeout_; }

protected:
    std::unique_lock<std::timed_mutex> acquire_lock_(std::chrono::milliseconds timeout) {
        TORCH_CHECK(PyGILState_Check() == 0,
            "FAIL_CLOSED: proibido adquirir mutex enquanto o GIL estiver retido para evitar deadlock");
        std::unique_lock<std::timed_mutex> guard(mutex_, std::defer_lock);
        if (!guard.try_lock()) { // caminho rápido sem contenção
            TORCH_CHECK(guard.try_lock_for(timeout),
                "FAIL_CLOSED: timeout ao adquirir std::timed_mutex apos ", timeout.count(), " ms");
        }
        return guard;
    }

    std::unique_lock<std::timed_mutex> acquire_lock_() { return acquire_lock_(lock_timeout_); }

    void lock_() {
        auto guard = acquire_lock_();
        guard.release();
    }

    void unlock_() noexcept { mutex_.unlock(); }

private:
    std::timed_mutex mutex_;
    std::chrono::milliseconds lock_timeout_{kDefaultLockTimeout};
};

} // namespace deepinfer
