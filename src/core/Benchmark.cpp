#include "Benchmark.h"
#include "I18n.h"

#include "PatternScan.h"
#include "PointerScanner.h"
#include "Process.h"
#include "RegionMap.h"
#include "ScanSession.h"
#include "Types.h"

#include <windows.h>
#include <psapi.h>
#include <shlobj.h>
#include <tlhelp32.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <sstream>

namespace sieve {

namespace {

using Clock = std::chrono::steady_clock;
double Seconds(Clock::time_point a, Clock::time_point b) { return std::chrono::duration<double>(b - a).count(); }

std::string Fixed(double v, int decimals) {
    char buf[64];
    snprintf(buf, sizeof(buf), "%.*f", decimals, v);
    return buf;
}

// Runs a ScanSession step on its own Job and waits for it, forwarding cancellation.
bool WaitScan(Job& inner, Job& outer) {
    while (inner.Busy()) {
        if (outer.Cancelled()) inner.Cancel();
        outer.SetProgress(inner.Progress());
        Sleep(3);
    }
    inner.Join();
    return !outer.Cancelled();
}

std::wstring HistoryPath() {
    wchar_t* base = nullptr;
    std::wstring dir = L".";
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_RoamingAppData, 0, nullptr, &base)) && base) {
        dir = std::wstring(base) + L"\\Sieve";
        CoTaskMemFree(base);
    }
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir + L"\\benchmark.txt";
}

std::string Clean(const std::string& s) {
    std::string o = s;
    for (auto& c : o)
        if (c == '\t' || c == '\n' || c == '\r') c = ' ';
    return o;
}

} // namespace

std::string FormatBytes(uint64_t b) {
    const double gb = b / (1024.0 * 1024.0 * 1024.0);
    if (gb >= 1.0) return Fixed(gb, gb >= 10 ? 0 : 1) + " GB";
    const double mb = b / (1024.0 * 1024.0);
    if (mb >= 1.0) return Fixed(mb, mb >= 100 ? 0 : 1) + " MB";
    return Fixed(b / 1024.0, 0) + " KB";
}

// =================================================================================================
// engine suite
// =================================================================================================
std::vector<BenchResult> RunEngineBenchmark(const Process& proc, Job& job) {
    std::vector<BenchResult> out;
    const int steps = 6;
    // Status is "<step>/<steps> <name>"; progress is the current step's own progress.
    auto stepStart = [&](int i, const char* what) {
        job.SetStatus(std::to_string(i + 1) + "/" + std::to_string(steps) + " " + what);
        job.SetProgress(0.0f);
    };

    const std::vector<Region> regions = QueryRegions(proc, RegionFilter::ForValues());
    const uint64_t valueBytes = TotalSize(regions);

    // 1. raw read throughput (one thread, 1 MiB chunks, up to 768 MiB or 2 s)
    stepStart(0, T("메모리 읽기"));
    {
        BenchResult r{ "read", T("메모리 읽기"), 0, "MB/s", true };
        std::vector<uint8_t> buf(1u << 20);
        uint64_t total = 0;
        const auto t0 = Clock::now();
        bool stop = false;
        for (int pass = 0; pass < 256 && !stop; ++pass)
            for (const Region& rg : regions) {
                for (uint64_t off = 0; off < rg.size; off += buf.size()) {
                    const size_t n = (size_t)std::min<uint64_t>(buf.size(), rg.size - off);
                    total += proc.Read(rg.base + off, buf.data(), n);
                    job.SetProgress((float)std::max(total / double(768ull << 20), Seconds(t0, Clock::now()) / 2.0));
                    if (total >= (768ull << 20) || Seconds(t0, Clock::now()) > 2.0 || job.Cancelled()) { stop = true; break; }
                }
                if (stop) break;
            }
        const double s = std::max(1e-6, Seconds(t0, Clock::now()));
        r.ok = total > 0;
        r.value = total / (1024.0 * 1024.0) / s;
        r.detail = Tf("%s를 %s초에 · 스레드 1개", FormatBytes(total).c_str(), Fixed(s, 2).c_str());
        if (!r.ok) r.error = T("읽을 수 있는 메모리가 없어요.");
        out.push_back(r);
    }
    if (job.Cancelled()) return out;

    // 2 + 3. first / next scan (4-byte integer, exact) — the everyday path
    ScanSession scan;
    ScanRequest req;
    req.type = ValueType::I32;
    req.mode = ScanMode::Exact;
    req.a = "100";
    req.alignment = 4;
    req.filter = RegionFilter::ForValues();
    stepStart(1, T("첫 스캔"));
    {
        BenchResult r{ "scan1", T("첫 스캔 (정수)"), 0, "MB/s", true };
        Job inner;
        std::string err;
        const auto t0 = Clock::now();
        if (scan.StartFirst(proc, req, inner, &err) && WaitScan(inner, job)) {
            const double s = std::max(1e-6, Seconds(t0, Clock::now()));
            r.ok = true;
            r.value = valueBytes / (1024.0 * 1024.0) / s;
            r.detail = Tf("%s · %s ms · 후보 %s개 · 스레드 %d개", FormatBytes(valueBytes).c_str(), Fixed(s * 1000, 0).c_str(), FormatCount(scan.Count()).c_str(),
                          (int)WorkerCount());
        } else {
            r.error = err.empty() ? T("취소됐어요.") : err;
        }
        out.push_back(r);
    }
    if (job.Cancelled()) return out;

    stepStart(2, T("다음 스캔"));
    {
        BenchResult r{ "scan2", T("다음 스캔"), 0, "ms", false };
        Job inner;
        std::string err;
        ScanRequest next = req;
        next.mode = ScanMode::Unchanged;
        const uint64_t before = scan.Count();
        const auto t0 = Clock::now();
        if (scan.Active() && scan.StartNext(proc, next, inner, &err) && WaitScan(inner, job)) {
            const double s = Seconds(t0, Clock::now());
            r.ok = true;
            r.value = s * 1000.0;
            r.detail = Tf("후보 %s개 → %s개", FormatCount(before).c_str(), FormatCount(scan.Count()).c_str());
        } else {
            r.error = err.empty() ? T("첫 스캔 결과가 없어서 건너뛰었어요.") : err;
        }
        out.push_back(r);
    }
    scan.Reset();
    if (job.Cancelled()) return out;

    // 4. byte pattern over code
    stepStart(3, T("바이트 패턴"));
    {
        BenchResult r{ "aob", T("바이트 패턴 검색"), 0, "MB/s", true };
        auto pat = Pattern::Parse("48 8B 05 ?? ?? ?? ?? 48 85 C0");
        const RegionFilter f = RegionFilter::ForCode();
        const uint64_t codeBytes = TotalSize(QueryRegions(proc, f));
        const auto t0 = Clock::now();
        const auto hits = FindPattern(proc, *pat, f, 100000, &job);
        const double s = std::max(1e-6, Seconds(t0, Clock::now()));
        r.ok = !job.Cancelled();
        r.value = codeBytes / (1024.0 * 1024.0) / s;
        r.detail = FormatBytes(codeBytes) + " · " + Fixed(s * 1000, 0) + " ms · " + FormatCount(hits.size()) + T("곳");
        out.push_back(r);
    }
    if (job.Cancelled()) return out;

    // 5. pointer map (the expensive part of a pointer scan)
    stepStart(4, T("포인터 맵"));
    {
        BenchResult r{ "ptrmap", T("포인터 맵 만들기"), 0, "ms", false };
        uint64_t target = 0;
        for (const Region& rg : regions)
            if (rg.size >= 0x2000) { target = rg.base + rg.size / 2; break; }
        if (!target) {
            r.error = T("기준 주소를 고를 수 없어요.");
        } else {
            PointerScanner ps;
            PointerScanConfig cfg;
            cfg.target = target;
            cfg.maxDepth = 2;
            cfg.maxOffset = 0x400;
            cfg.maxResults = 2000;
            std::string err;
            const auto t0 = Clock::now();
            if (ps.Run(proc, cfg, &job, &err) && !job.Cancelled()) {
                const double s = Seconds(t0, Clock::now());
                r.ok = true;
                r.value = s * 1000.0;
                r.detail = Tf("깊이 2 · 경로 %s개", FormatCount(ps.Results().size()).c_str());
            } else {
                r.error = err.empty() ? T("취소됐어요.") : err;
            }
        }
        out.push_back(r);
    }
    if (job.Cancelled()) return out;

    // 6. small writes (what "freeze" does), against a scratch buffer in Sieve itself
    stepStart(5, T("값 쓰기"));
    {
        BenchResult r{ "write", T("값 쓰기 (고정 속도)"), 0, T("만 회/초"), true };
        Process self;
        void* scratch = VirtualAlloc(nullptr, 64 * 1024, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (scratch && self.Open(GetCurrentProcessId())) {
            const uint64_t base = (uint64_t)(uintptr_t)scratch;
            uint32_t v = 0;
            uint64_t n = 0;
            const auto t0 = Clock::now();
            while (Seconds(t0, Clock::now()) < 0.6 && !job.Cancelled()) {
                job.SetProgress((float)(Seconds(t0, Clock::now()) / 0.6));
                for (int i = 0; i < 256; ++i, ++n) {
                    ++v;
                    self.Write(base + (n % 4096) * 4, &v, 4);
                }
            }
            const double s = std::max(1e-6, Seconds(t0, Clock::now()));
            r.ok = true;
            r.value = n / s / 10000.0;
            r.detail = Tf("4바이트 쓰기 %s번 · Sieve 자신의 메모리에서만 측정", FormatCount(n).c_str());
        } else {
            r.error = T("측정용 메모리를 만들 수 없어요.");
        }
        if (scratch) VirtualFree(scratch, 0, MEM_RELEASE);
        out.push_back(r);
    }
    job.SetProgress(1.0f);
    job.SetStatus(T("완료"));
    return out;
}

// =================================================================================================
// history
//   run<TAB>when<TAB>target
//   res<TAB>key<TAB>value<TAB>ok
// =================================================================================================
std::vector<BenchRun> LoadBenchHistory() {
    std::vector<BenchRun> runs;
    FILE* f = _wfopen(HistoryPath().c_str(), L"rb");
    if (!f) return runs;
    std::string data;
    char buf[8192];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) data.append(buf, n);
    fclose(f);
    std::istringstream is(data);
    std::string line;
    while (std::getline(is, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::vector<std::string> p;
        std::string cur;
        for (char c : line) {
            if (c == '\t') { p.push_back(cur); cur.clear(); }
            else cur += c;
        }
        p.push_back(cur);
        if (p[0] == "run" && p.size() >= 3) runs.push_back({ p[1], p[2], {} });
        else if (p[0] == "res" && p.size() >= 4 && !runs.empty()) {
            BenchResult r;
            r.key = p[1];
            r.value = atof(p[2].c_str());
            r.ok = p[3] == "1";
            runs.back().results.push_back(r);
        }
    }
    std::reverse(runs.begin(), runs.end());   // file is oldest first
    return runs;
}

bool AppendBenchHistory(const BenchRun& run) {
    std::vector<BenchRun> runs = LoadBenchHistory();   // newest first
    runs.insert(runs.begin(), run);
    if (runs.size() > 20) runs.resize(20);
    std::ostringstream os;
    for (auto it = runs.rbegin(); it != runs.rend(); ++it) {
        os << "run\t" << Clean(it->when) << "\t" << Clean(it->target) << "\n";
        for (auto& r : it->results) os << "res\t" << r.key << "\t" << Fixed(r.value, 4) << "\t" << (r.ok ? 1 : 0) << "\n";
    }
    const std::string s = os.str();
    FILE* f = _wfopen(HistoryPath().c_str(), L"wb");
    if (!f) return false;
    const bool ok = fwrite(s.data(), 1, s.size(), f) == s.size();
    fclose(f);
    return ok;
}

const BenchResult* FindResult(const BenchRun& run, const std::string& key) {
    for (auto& r : run.results)
        if (r.key == key && r.ok) return &r;
    return nullptr;
}

// =================================================================================================
// system / self
// =================================================================================================
SystemInfo QuerySystemInfo() {
    SystemInfo si;
    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        wchar_t name[256] = L"";
        DWORD size = sizeof(name), type = 0;
        if (RegQueryValueExW(k, L"ProcessorNameString", nullptr, &type, (LPBYTE)name, &size) == ERROR_SUCCESS && type == REG_SZ)
            si.cpu = Trim(ToUtf8(name));
        RegCloseKey(k);
    }
    if (si.cpu.empty()) si.cpu = T("알 수 없는 CPU");
    SYSTEM_INFO sys;
    GetNativeSystemInfo(&sys);
    si.logicalCores = sys.dwNumberOfProcessors;
    MEMORYSTATUSEX ms{ sizeof(ms) };
    if (GlobalMemoryStatusEx(&ms)) {
        si.ramTotal = ms.ullTotalPhys;
        si.ramAvail = ms.ullAvailPhys;
    }
    // RtlGetVersion tells the truth even without a compatibility manifest.
    typedef LONG(WINAPI * RtlGetVersionFn)(OSVERSIONINFOW*);
    OSVERSIONINFOW vi{ sizeof(vi) };
    if (auto fn = (RtlGetVersionFn)(void*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion")) fn(&vi);
    const bool win11 = vi.dwMajorVersion == 10 && vi.dwBuildNumber >= 22000;
    si.os = (vi.dwMajorVersion == 10 ? std::string(win11 ? "Windows 11" : "Windows 10") : "Windows " + std::to_string(vi.dwMajorVersion) + "." + std::to_string(vi.dwMinorVersion)) +
            T(" (빌드 ") + std::to_string(vi.dwBuildNumber) + ")";
    SYSTEM_POWER_STATUS ps;
    if (GetSystemPowerStatus(&ps)) {
        si.onBattery = ps.ACLineStatus == 0;
        si.batterySaver = ps.SystemStatusFlag == 1;
    }
    return si;
}

void SelfMonitor::Sample() {
    FILETIME c, e, kt, ut, now;
    GetProcessTimes(GetCurrentProcess(), &c, &e, &kt, &ut);
    GetSystemTimeAsFileTime(&now);
    auto u64 = [](const FILETIME& f) { return ((uint64_t)f.dwHighDateTime << 32) | f.dwLowDateTime; };
    const uint64_t proc = u64(kt) + u64(ut), wall = u64(now);
    if (lastWall_ && wall > lastWall_) {
        SYSTEM_INFO sys;
        GetSystemInfo(&sys);
        cpu_ = 100.0 * (double)(proc - lastProc_) / (double)(wall - lastWall_) / std::max<DWORD>(1, sys.dwNumberOfProcessors);
    }
    lastProc_ = proc;
    lastWall_ = wall;

    PROCESS_MEMORY_COUNTERS_EX pmc{};
    pmc.cb = sizeof(pmc);
    if (K32GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS*)&pmc, sizeof(pmc))) {
        ws_ = pmc.WorkingSetSize;
        priv_ = pmc.PrivateUsage;
    }
    DWORD hc = 0;
    if (GetProcessHandleCount(GetCurrentProcess(), &hc)) handles_ = hc;
    threads_ = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        THREADENTRY32 te{ sizeof(te) };
        const DWORD me = GetCurrentProcessId();
        if (Thread32First(snap, &te))
            do {
                if (te.th32OwnerProcessID == me) ++threads_;
            } while (Thread32Next(snap, &te));
        CloseHandle(snap);
    }
}

} // namespace sieve
