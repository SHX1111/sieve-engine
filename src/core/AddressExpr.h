// AddressExpr.h : addresses that survive restarts.
//
// Syntax (all numbers hex):
//   7FF6A1B20010                 absolute address
//   game.exe+1A2B0               module-relative
//   game.exe+1A2B0 -> 10 -> -8   pointer chain: p = read(base); p = read(p+10) ... final = p + last
//   "My Game.exe"+10             quoted module name ("" stands for a " inside the quotes)
// Offsets wrap modulo 2^64.
// Resolution: p = base; for each offset o: p = *(ptr*)p + o
#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace sieve {

class Process;

struct AddressExpr {
    std::string          module;   // UTF-8; empty = absolute
    uint64_t             base = 0;
    std::vector<int64_t> offsets;

    static AddressExpr Absolute(uint64_t a) { AddressExpr e; e.base = a; return e; }
    static std::optional<AddressExpr> Parse(const std::string& text);

    bool        IsPointer() const { return !offsets.empty(); }
    std::string ToString() const;
    // Fills `chain` (optional) with every intermediate address, for display.
    bool        Resolve(const Process& proc, uint64_t& out, std::vector<uint64_t>* chain = nullptr) const;

    bool operator==(const AddressExpr& o) const { return module == o.module && base == o.base && offsets == o.offsets; }
};

} // namespace sieve
