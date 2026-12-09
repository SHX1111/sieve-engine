// ScanSession.h : first scan / next scan over the target's memory.
//
// Storage model ("adaptive blocks"):
//   The scanned address space is cut into blocks of at most kBlockSize bytes.
//   Each block keeps its surviving candidates in whichever form is smaller:
//     - sparse : sorted offsets + the value seen at each offset last time
//     - dense  : a full copy of the block's bytes + one bit per aligned slot
//   "Unknown initial value" starts dense; most other scans start sparse.
//   After every scan each block re-picks its cheapest form.
#pragma once
#include "Parallel.h"
#include "RegionMap.h"
#include "Types.h"

#include <cstdint>
#include <string>
#include <vector>

namespace sieve {

class Process;

struct ScanRequest {
    ValueType    type = ValueType::I32;
    ScanMode     mode = ScanMode::Exact;
    std::string  a, b;               // operands as typed by the user
    bool         hex = false;
    uint32_t     alignment = 4;       // 1 = scan every byte
    bool         caseSensitive = true;
    RegionFilter filter;
};

struct ResultRef {
    uint32_t block;
    uint32_t offset;
};

// Text pattern prepared for matching (internal to ScanSession).
// Case-insensitive: simple Unicode case folding (CaseFoldTable) of BMP characters.
//   UTF-16: unit by unit; surrogate pairs (outside the BMP) compare exactly.
//   UTF-8: code point by code point, and each found character must take as many bytes as the typed
//   one. Latin-1/Extended, Greek, Cyrillic etc. keep their length across case; the few pairs that
//   don't (e.g. Kelvin sign / 'k', 'ſ' / 's') and 4-byte characters only match exactly.
struct TextKey {
    std::vector<uint16_t> fold;    // folded pattern: per UTF-16 unit / per UTF-8 character
    std::vector<uint8_t>  lens;    // UTF-8: bytes per character; 0 = byte compared exactly
    std::vector<uint8_t>  first;   // bytes a match can start with
};

class ScanSession {
public:
    static constexpr uint32_t kBlockSize  = 4u << 20;     // 4 MiB
    static constexpr size_t   kMaxListed  = 1000000;      // rows materialised for the UI
    static constexpr uint64_t kUndoLimit  = 512ull << 20; // keep an undo copy only below this size

    // Validate synchronously, then run on `job`. Returns false (with error) if the request is invalid.
    bool StartFirst(const Process& proc, const ScanRequest& req, Job& job, std::string* error);
    bool StartNext(const Process& proc, const ScanRequest& req, Job& job, std::string* error);
    // Same as above but run on the calling thread, which must be `job`'s worker (Smart Scan runs several in one job).
    bool RunFirstNow(const Process& proc, const ScanRequest& req, Job& job, std::string* error);
    bool RunNextNow(const Process& proc, const ScanRequest& req, Job& job, std::string* error);
    bool Validate(const ScanRequest& req, bool first, std::string* error) const { Operands o; return Prepare(req, first, o, error); }
    void Reset();

    // Only call these while the job is idle.
    bool        Active() const { return scanCount_ > 0; }
    int         ScanCount() const { return scanCount_; }
    uint64_t    Count() const { return total_; }
    ValueType   Type() const { return type_; }
    size_t      ValueSize() const { return valueSize_; }
    uint32_t    Alignment() const { return align_; }
    double      LastMs() const { return lastMs_; }
    uint64_t    LastBytes() const { return lastBytes_; }   // bytes read by the last scan
    uint64_t    MemoryBytes() const;
    bool        LastCancelled() const { return lastCancelled_; }
    bool        CanUndo() const { return hasUndo_; }
    void        Undo();   // restore the candidates from before the last next-scan (one level)

    const std::vector<ResultRef>& Listed() const { return listed_; }
    uint64_t AddressOf(const ResultRef& r) const { return blocks_[r.block].base + r.offset; }
    bool     PreviousValue(const ResultRef& r, uint8_t* out) const;   // ValueSize() bytes

private:
    struct Block {
        uint64_t base = 0;
        uint32_t size = 0;       // slots start inside [0, size)
        uint32_t readSize = 0;   // size + tail so values may straddle the block end
        bool     dense = false;
        std::vector<uint64_t> bits;      // dense: one bit per slot
        std::vector<uint8_t>  snapshot;  // dense: readSize bytes
        std::vector<uint32_t> offs;      // sparse: sorted offsets
        std::vector<uint8_t>  vals;      // sparse: valueSize bytes per offset
        uint64_t count = 0;
    };

    struct Operands {
        Number a, b;
        std::vector<uint8_t> text;  // string scans
        TextKey key;                // built from text
        bool caseSensitive = true;
        bool uns = false;           // compare integers unsigned (an operand only fits that reading)
    };

    struct Scratch {                // per worker, reused across blocks
        std::vector<uint8_t>  buf, bad;
        std::vector<uint64_t> bits;
    };

    struct Tally {
        std::atomic<uint64_t> bytes{ 0 };
        std::atomic<bool>     gone{ false };   // the target exited mid-scan
    };

    bool Prepare(const ScanRequest& req, bool first, Operands& ops, std::string* error) const;
    void RunFirst(const Process& proc, ScanRequest req, Operands ops, Job& job);
    void RunNext(const Process& proc, ScanRequest req, Operands ops, Job& job);
    void Finish(Job& job, double ms, uint64_t bytes, const char* note = nullptr);
    void Rebuild();   // totals + listed rows
    void Compact(Block& b) const;   // choose dense/sparse
    void StoreHits(Block& b, Scratch& s, size_t words) const;   // first scan: bitmap -> block
    void LostBlock(const Process& p, Block& b, Tally& t) const; // nothing in the block was readable

    template <typename T> void FirstBlockT(const Process&, Block&, const Operands&, ScanMode, Scratch&, Tally&) const;
    template <typename T> void NextBlockT(const Process&, Block&, const Operands&, ScanMode, Scratch&, Tally&) const;
    void FirstBlockText(const Process&, Block&, const Operands&, Scratch&, Tally&) const;
    void NextBlockText(const Process&, Block&, const Operands&, ScanMode, Scratch&, Tally&) const;

    std::vector<Block>     blocks_;
    std::vector<Block>     undoBlocks_;
    bool       hasUndo_ = false;
    std::vector<ResultRef> listed_;
    ValueType  type_ = ValueType::I32;
    size_t     valueSize_ = 4;
    uint32_t   align_ = 4;
    uint64_t   total_ = 0;
    int        scanCount_ = 0;
    double     lastMs_ = 0;
    uint64_t   lastBytes_ = 0;
    bool       lastCancelled_ = false;
};

} // namespace sieve
