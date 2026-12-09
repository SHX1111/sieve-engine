// SmartScan.h : "Smart Scan" — the user types the value they see, Sieve searches every
// value type that number could be stored as, and the game's own changes decide which
// type is real. Each type is a "lane" (an ordinary ScanSession); lanes that run out of
// candidates drop out, and once one lane is left the UI takes it over as a normal scan.
#pragma once
#include "ScanSession.h"

#include <memory>
#include <string>
#include <vector>

namespace sieve {

// Value types a typed value could be stored as, most likely first.
// Integers: 4-byte int, float, double (8-byte int instead of 4-byte when it doesn't fit).
// Decimals: float, double. Anything else: text (UTF-8 and UTF-16).
// `wide` adds 1-byte / 2-byte integers for the "search smaller types too" retry.
// `normalized` receives the text to scan for ("1,500" -> "1500"). Empty result = nothing to search.
std::vector<ValueType> SmartTypesFor(const std::string& text, bool wide, std::string* normalized = nullptr);

class SmartScan {
public:
    struct Lane {
        ValueType type = ValueType::I32;
        std::unique_ptr<ScanSession> session;
        bool alive = true;        // still has candidates and was not ruled out
        bool scannedLast = false; // took part in the last step (for undo)
        bool aliveBefore = true;  // alive before the last step (for undo)
    };

    // Validates every lane first, then scans them one after another on `job`.
    bool StartFirst(const Process& proc, const ScanRequest& base, const std::vector<ValueType>& types, Job& job, std::string* error);
    // Lanes the request can't apply to (e.g. "12.5" on an integer lane) are ruled out.
    bool StartNext(const Process& proc, const ScanRequest& base, Job& job, std::string* error);
    void Reset();

    // Only call these while the job is idle.
    bool     Active() const;
    uint64_t Count() const;
    int      AliveCount() const;
    bool     AllText() const;
    bool     CanUndo() const;
    void     Undo();
    bool     LastCancelled() const { return cancelled_; }
    std::vector<Lane>&       Lanes() { return lanes_; }
    const std::vector<Lane>& Lanes() const { return lanes_; }

    // Move the only surviving lane into `out` (AliveCount() must be 1). Resets this object.
    bool TakeSingle(ScanSession& out, ValueType& type);

private:
    static ScanRequest LaneRequest(const ScanRequest& base, ValueType t);

    std::vector<Lane> lanes_;
    bool  cancelled_ = false;
    int   steps_ = 0;
    bool  undoable_ = false;   // a next step happened and was not undone yet
};

} // namespace sieve
