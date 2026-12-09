// PointerScanner.h : find stable pointer paths (module+offset -> o1 -> o2 ...) to an address.
//
// 1. Pointer map: every aligned pointer-sized value in writable memory that lands inside
//    committed memory is recorded as (value, where-it-is-stored), sorted by value.
// 2. Backward search: starting from the target, look up every stored pointer whose value is
//    within [addr - maxOffset, addr]; each hit becomes a node one level up. A node stored
//    inside a module image is a static base and closes a path.
#pragma once
#include "AddressExpr.h"
#include "Parallel.h"

#include <cstdint>
#include <string>
#include <vector>

namespace sieve {

class Process;

struct PointerScanConfig {
    uint64_t target = 0;
    int      maxDepth = 4;
    uint32_t maxOffset = 0x1000;
    size_t   maxResults = 20000;
    bool     includeMapped = false;
};

class PointerScanner {
public:
    // Synchronous; call from a Job.
    bool Run(const Process& proc, const PointerScanConfig& cfg, Job* job, std::string* error);
    // Keep only paths that still resolve to `newTarget` (e.g. after restarting the game).
    size_t Rescan(const Process& proc, uint64_t newTarget, Job* job);

    const std::vector<AddressExpr>& Results() const { return results_; }
    void Clear() { results_.clear(); }
    size_t MapSize() const { return mapSize_; }

private:
    std::vector<AddressExpr> results_;
    size_t mapSize_ = 0;
};

} // namespace sieve
