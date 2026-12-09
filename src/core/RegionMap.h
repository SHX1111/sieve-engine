// RegionMap.h : which parts of the target's address space are worth scanning.
#pragma once
#include <cstdint>
#include <vector>

namespace sieve {

class Process;

enum class Tri : int8_t { Any = -1, No = 0, Yes = 1 };

struct RegionFilter {
    Tri      writable   = Tri::Yes;
    Tri      executable = Tri::Any;
    Tri      copyOnWrite = Tri::Any;   // untouched module .data pages are copy-on-write
    bool     typePrivate = true;   // heap, stacks, VirtualAlloc
    bool     typeImage   = true;   // exe/dll sections
    bool     typeMapped  = false;  // file mappings, shared memory
    uint64_t start = 0x10000;
    uint64_t end   = 0x7FFFFFFEFFFFull;

    static RegionFilter ForValues()   { return RegionFilter{}; }
    static RegionFilter ForCode()     { RegionFilter f; f.writable = Tri::Any; f.executable = Tri::Any; f.copyOnWrite = Tri::Any; return f; }
    static RegionFilter Everything()  { RegionFilter f; f.writable = Tri::Any; f.copyOnWrite = Tri::Any; f.typeMapped = true; return f; }
};

struct Region {
    uint64_t base = 0;
    uint64_t size = 0;
    uint32_t protect = 0;
    uint32_t type = 0;
    uint64_t End() const { return base + size; }
};

// Committed, readable regions matching the filter, sorted by address, clipped to [start, end).
std::vector<Region> QueryRegions(const Process& proc, const RegionFilter& filter);

// Sorted, merged readable ranges — used to test "does this value look like a pointer".
class AddressSpaceIndex {
public:
    void Build(const Process& proc);
    bool Contains(uint64_t a) const;
    bool Empty() const { return starts_.empty(); }
private:
    bool Search(uint64_t a) const;
    std::vector<uint64_t> starts_, ends_;
    std::vector<uint64_t> windows_;   // one bit per 4 GiB window that holds any range (fast reject)
};

uint64_t TotalSize(const std::vector<Region>& regions);

// Joins regions that touch (base == previous end) so a scan can see values / byte patterns that
// straddle a region boundary. A joined region keeps the first part's protect / type.
std::vector<Region> MergeTouching(std::vector<Region> regions);

} // namespace sieve
