#include "RegionMap.h"
#include "Process.h"

#include <windows.h>
#include <algorithm>

namespace sieve {

namespace {

constexpr DWORD kReadable = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                            PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
constexpr DWORD kWritable = PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
constexpr DWORD kExec     = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
constexpr DWORD kCow      = PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY;

bool TriOk(Tri t, bool has) {
    if (t == Tri::Any) return true;
    return (t == Tri::Yes) == has;
}

template <typename Fn>
void WalkCommitted(const Process& proc, uint64_t start, uint64_t end, Fn&& fn) {
    uint64_t addr = start;
    const uint64_t limit = std::min(end, proc.MaxUserAddress() + 1);
    MEMORY_BASIC_INFORMATION mbi{};
    while (addr < limit) {
        if (VirtualQueryEx(proc.Handle(), reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) != sizeof(mbi)) break;
        const uint64_t base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
        const uint64_t next = base + mbi.RegionSize;
        if (next <= addr) break;   // defensive: never loop forever
        if (mbi.State == MEM_COMMIT && !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) && (mbi.Protect & kReadable))
            fn(mbi, std::max(base, start), std::min(next, limit));
        addr = next;
    }
}

} // namespace

std::vector<Region> QueryRegions(const Process& proc, const RegionFilter& f) {
    std::vector<Region> out;
    if (!proc.IsOpen()) return out;
    WalkCommitted(proc, f.start, f.end, [&](const MEMORY_BASIC_INFORMATION& mbi, uint64_t lo, uint64_t hi) {
        const DWORD p = mbi.Protect & 0xFF;
        if (!TriOk(f.writable, (p & kWritable) != 0)) return;
        if (!TriOk(f.executable, (p & kExec) != 0)) return;
        if (!TriOk(f.copyOnWrite, (p & kCow) != 0)) return;
        if (mbi.Type == MEM_PRIVATE && !f.typePrivate) return;
        if (mbi.Type == MEM_IMAGE && !f.typeImage) return;
        if (mbi.Type == MEM_MAPPED && !f.typeMapped) return;
        if (hi <= lo) return;
        out.push_back(Region{ lo, hi - lo, mbi.Protect, mbi.Type });
    });
    return out;
}

void AddressSpaceIndex::Build(const Process& proc) {
    starts_.clear();
    ends_.clear();
    windows_.clear();
    WalkCommitted(proc, 0x10000, ~0ull, [&](const MEMORY_BASIC_INFORMATION&, uint64_t lo, uint64_t hi) {
        if (!ends_.empty() && ends_.back() == lo) ends_.back() = hi;    // merge neighbours
        else { starts_.push_back(lo); ends_.push_back(hi); }
    });
    if (starts_.empty()) return;
    windows_.assign((size_t)((ends_.back() - 1) >> 32) / 64 + 1, 0);
    for (size_t i = 0; i < starts_.size(); ++i)
        for (uint64_t w = starts_[i] >> 32; w <= (ends_[i] - 1) >> 32; ++w) windows_[w / 64] |= 1ull << (w % 64);
}

// Called for every pointer-sized value while building a pointer map: most values are rejected
// by the bounds or the window bitmap before the binary search.
bool AddressSpaceIndex::Contains(uint64_t a) const {
    if (starts_.empty() || a < starts_.front() || a >= ends_.back()) return false;
    const uint64_t w = a >> 32;
    if (!((windows_[w / 64] >> (w % 64)) & 1)) return false;
    return Search(a);
}

bool AddressSpaceIndex::Search(uint64_t a) const {
    auto it = std::upper_bound(starts_.begin(), starts_.end(), a);
    if (it == starts_.begin()) return false;
    size_t i = (size_t)(it - starts_.begin()) - 1;
    return a < ends_[i];
}

uint64_t TotalSize(const std::vector<Region>& regions) {
    uint64_t t = 0;
    for (auto& r : regions) t += r.size;
    return t;
}

std::vector<Region> MergeTouching(std::vector<Region> regions) {
    size_t w = 0;
    for (size_t i = 0; i < regions.size(); ++i) {
        if (w > 0 && regions[w - 1].End() == regions[i].base) regions[w - 1].size += regions[i].size;
        else regions[w++] = regions[i];
    }
    regions.resize(w);
    return regions;
}

} // namespace sieve
