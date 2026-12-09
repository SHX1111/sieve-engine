// PatternScan.h : array-of-bytes search with wildcards ("48 8B 05 ?? ?? ?? ?? 89").
#pragma once
#include "Parallel.h"
#include "RegionMap.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace sieve {

class Process;

struct Pattern {
    std::vector<uint8_t> bytes;
    std::vector<uint8_t> mask;   // 1 = byte must match, 0 = wildcard
    size_t anchor = 0;           // first non-wildcard index

    static std::optional<Pattern> Parse(const std::string& text, std::string* error = nullptr);
    size_t Size() const { return bytes.size(); }
    std::string ToString() const;
};

// Runs synchronously (call it from a Job). Results are sorted and capped at maxResults.
// Unreadable pages inside a region are skipped; the rest of the region is still searched.
std::vector<uint64_t> FindPattern(const Process& proc, const Pattern& pat, const RegionFilter& filter,
                                  size_t maxResults, Job* job);
// Same over explicit address ranges (sorted, non-overlapping). A match may span touching ranges
// only if they were merged into one (see MergeTouching).
std::vector<uint64_t> FindPatternIn(const Process& proc, const Pattern& pat, const std::vector<Region>& ranges,
                                    size_t maxResults, Job* job);

} // namespace sieve
