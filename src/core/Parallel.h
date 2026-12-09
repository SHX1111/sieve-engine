// Parallel.h : tiny helpers for multi-threaded work and background jobs.
#pragma once
#include "I18n.h"

#include <algorithm>
#include <atomic>
#include <exception>
#include <functional>
#include <mutex>
#include <new>
#include <string>
#include <thread>
#include <vector>

namespace sieve {

inline unsigned WorkerCount() {
    unsigned n = std::thread::hardware_concurrency();
    return std::clamp(n ? n : 4u, 1u, 16u);
}

// Runs fn(index, workerId) for index in [0, count) on all cores, work-stealing via an atomic cursor.
// An exception thrown by fn stops handing out work and is rethrown on the calling thread after
// every worker has finished (an escaped exception on a worker would otherwise end the program).
template <typename Fn>
void ParallelFor(size_t count, Fn&& fn) {
    if (count == 0) return;
    const unsigned workers = (unsigned)std::min<size_t>(WorkerCount(), count);
    std::atomic<size_t> cursor{ 0 };
    std::exception_ptr error;
    std::mutex errorMutex;
    auto body = [&](unsigned wid) {
        try {
            for (;;) {
                size_t i = cursor.fetch_add(1, std::memory_order_relaxed);
                if (i >= count) break;
                fn(i, wid);
            }
        } catch (...) {
            cursor.store(count);
            std::lock_guard<std::mutex> lk(errorMutex);
            if (!error) error = std::current_exception();
        }
    };
    std::vector<std::thread> pool;
    if (workers > 1) {
        pool.reserve(workers - 1);
        for (unsigned w = 1; w < workers; ++w) {
            try { pool.emplace_back(body, w); } catch (...) { break; }   // run with fewer threads
        }
    }
    body(0);
    for (auto& t : pool) t.join();
    if (error) std::rethrow_exception(error);
}

// One background task at a time with progress / cancel / status text.
class Job {
public:
    ~Job() { Cancel(); Join(); }

    bool Busy() const { return busy_.load(std::memory_order_acquire); }
    float Progress() const { return progress_.load(std::memory_order_relaxed); }
    void SetProgress(float p) { progress_.store(rangeBase_ + p * rangeSpan_, std::memory_order_relaxed); }
    // Map later SetProgress(0..1) calls onto [base, base + span] (one job running several passes).
    void SetProgressRange(float base, float span) { rangeBase_ = base; rangeSpan_ = span; }
    bool Cancelled() const { return cancel_.load(std::memory_order_relaxed); }
    void Cancel() { cancel_.store(true); }

    void SetStatus(const std::string& s) { std::lock_guard<std::mutex> lk(m_); status_ = s; }
    // Shown in front of every status line until cleared (e.g. "정수 · 1/3").
    void SetStatusPrefix(const std::string& s) { std::lock_guard<std::mutex> lk(m_); prefix_ = s; }
    std::string Status() const { std::lock_guard<std::mutex> lk(m_); return prefix_.empty() ? status_ : prefix_ + " · " + status_; }

    // Returns false if a job is already running.
    bool Start(std::function<void(Job&)> work) {
        if (Busy()) return false;
        Join();
        cancel_ = false;
        progress_ = 0.f;
        rangeBase_ = 0.f;
        rangeSpan_ = 1.f;
        SetStatusPrefix("");
        busy_.store(true, std::memory_order_release);
        try {
            thread_ = std::thread([this, work = std::move(work)] {
                try {
                    work(*this);
                } catch (const std::bad_alloc&) {
                    SetStatusPrefix("");
                    SetStatus(T("메모리가 부족해 작업을 멈췄습니다."));
                } catch (...) {
                    SetStatusPrefix("");
                    SetStatus(T("작업 중 오류가 생겨 멈췄습니다."));
                }
                progress_ = 1.f;
                busy_.store(false, std::memory_order_release);
            });
        } catch (...) {
            busy_.store(false, std::memory_order_release);
            return false;
        }
        return true;
    }

    void Join() { if (thread_.joinable()) thread_.join(); }

private:
    std::thread         thread_;
    std::atomic<bool>   busy_{ false };
    std::atomic<bool>   cancel_{ false };
    std::atomic<float>  progress_{ 0.f };
    mutable std::mutex  m_;
    std::string         status_, prefix_;
    float               rangeBase_ = 0.f, rangeSpan_ = 1.f;   // only touched by the job thread
};

} // namespace sieve
