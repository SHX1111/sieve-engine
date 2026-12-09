#include "FreezeService.h"
#include "Process.h"

#include <chrono>

namespace sieve {

void FreezeService::Start() {
    if (thread_.joinable()) return;
    {
        std::lock_guard<std::mutex> lk(m_);
        stop_ = false;
    }
    thread_ = std::thread([this] { Loop(); });
}

void FreezeService::Stop() {
    {
        std::lock_guard<std::mutex> lk(m_);
        stop_ = true;
    }
    cv_.notify_all();
    if (thread_.joinable()) thread_.join();
}

void FreezeService::Set(uint64_t id, const AddressExpr& addr, const std::vector<uint8_t>& bytes) {
    {
        std::lock_guard<std::mutex> lk(m_);
        entries_[id] = Entry{ addr, bytes };
    }
    std::lock_guard<std::mutex> wait(pass_);   // a pass that copied the old entries has finished
}

void FreezeService::Remove(uint64_t id) {
    {
        std::lock_guard<std::mutex> lk(m_);
        entries_.erase(id);
    }
    std::lock_guard<std::mutex> wait(pass_);
}

void FreezeService::Clear() {
    {
        std::lock_guard<std::mutex> lk(m_);
        entries_.clear();
    }
    std::lock_guard<std::mutex> wait(pass_);
}

bool FreezeService::Has(uint64_t id) const {
    std::lock_guard<std::mutex> lk(m_);
    return entries_.count(id) != 0;
}

void FreezeService::Loop() {
    std::vector<Entry> work;
    for (;;) {
        {
            // pass_ before m_: Set/Remove/Clear never hold both, so this order can't deadlock.
            std::lock_guard<std::mutex> pass(pass_);
            {
                std::lock_guard<std::mutex> lk(m_);
                if (stop_) break;
                work.clear();
                for (auto& kv : entries_) work.push_back(kv.second);
            }
            if (proc_.IsOpen()) {
                for (auto& e : work) {
                    uint64_t a;
                    if (e.addr.Resolve(proc_, a) && proc_.Write(a, e.bytes.data(), e.bytes.size())) ++writes_;
                }
            }
        }
        std::unique_lock<std::mutex> lk(m_);
        if (cv_.wait_for(lk, std::chrono::milliseconds(interval_.load()), [this] { return stop_; })) break;
    }
}

} // namespace sieve
