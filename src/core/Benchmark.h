// Benchmark.h : Sieve's own performance tests and system diagnostics.
//
// The engine suite only READS the target's memory. The write test runs against a scratch buffer
// inside Sieve's own process, so a benchmark can never change a game's values.
#pragma once
#include "Parallel.h"

#include <cstdint>
#include <string>
#include <vector>

namespace sieve {

class Process;

struct BenchResult {
    std::string key;                 // stable id: "read", "scan1", "scan2", "aob", "ptrmap", "write", "ui"
    std::string name;                // label (Korean)
    double      value = 0;           // headline number
    std::string unit;                // "MB/s", "ms", "만 회/초", "fps"
    bool        higherIsBetter = true;
    std::string detail;              // e.g. "1,024 MB를 0.42초에"
    bool        ok = false;
    std::string error;
};

struct BenchRun {
    std::string when;                // "2026-12-03 21:30"
    std::string target;              // what was measured ("game.exe" or "Sieve 자신")
    std::vector<BenchResult> results;
};

// Engine tests against `target` (read-only) plus the write test on Sieve itself. Synchronous:
// call it from a Job; progress 0..1 and the current step's name are reported through `job`.
std::vector<BenchResult> RunEngineBenchmark(const Process& target, Job& job);

std::vector<BenchRun> LoadBenchHistory();                    // newest first
bool                  AppendBenchHistory(const BenchRun& run);  // keeps the last 20 runs
const BenchResult*    FindResult(const BenchRun& run, const std::string& key);

struct SystemInfo {
    std::string cpu;                 // "AMD Ryzen 7 7800X3D 8-Core Processor"
    unsigned    logicalCores = 0;
    uint64_t    ramTotal = 0, ramAvail = 0;   // bytes
    std::string os;                  // "Windows 11 (빌드 26100)"
    bool        onBattery = false, batterySaver = false;
};
SystemInfo QuerySystemInfo();

// Sieve's own resource use. Call Sample() about once a second.
class SelfMonitor {
public:
    void   Sample();
    double CpuPercent() const { return cpu_; }        // of the whole machine (0..100)
    uint64_t WorkingSet() const { return ws_; }
    uint64_t PrivateBytes() const { return priv_; }
    unsigned Threads() const { return threads_; }
    unsigned Handles() const { return handles_; }
private:
    uint64_t lastProc_ = 0, lastWall_ = 0;
    double   cpu_ = 0;
    uint64_t ws_ = 0, priv_ = 0;
    unsigned threads_ = 0, handles_ = 0;
};

std::string FormatBytes(uint64_t bytes);    // "1.4 GB", "312 MB"

} // namespace sieve
