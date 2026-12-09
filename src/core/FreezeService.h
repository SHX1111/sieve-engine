// FreezeService.h : keeps "locked" values written back on a timer.
#pragma once
#include "AddressExpr.h"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

namespace sieve {

class Process;

class FreezeService {
public:
    explicit FreezeService(const Process& proc) : proc_(proc) {}
    ~FreezeService() { Stop(); }

    void Start();
    void Stop();

    // Set / Remove / Clear return once no write with the old entries can still happen, so a value
    // written right after Remove() isn't overwritten by a pass that was already under way.
    void Set(uint64_t id, const AddressExpr& addr, const std::vector<uint8_t>& bytes);
    void Remove(uint64_t id);
    void Clear();
    bool Has(uint64_t id) const;

    void SetIntervalMs(int ms) { interval_ = ms < 5 ? 5 : ms; }
    int  IntervalMs() const { return interval_; }
    uint64_t WriteCount() const { return writes_.load(); }

private:
    struct Entry { AddressExpr addr; std::vector<uint8_t> bytes; };
    void Loop();

    const Process&                         proc_;
    mutable std::mutex                     m_;
    std::mutex                             pass_;      // held by the loop while it writes
    std::condition_variable                cv_;
    std::unordered_map<uint64_t, Entry>    entries_;
    std::thread                            thread_;
    bool                                   stop_ = false;
    std::atomic<int>                       interval_{ 50 };
    std::atomic<uint64_t>                  writes_{ 0 };
};

} // namespace sieve
