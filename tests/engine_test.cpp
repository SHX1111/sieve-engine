// engine_test.cpp : spawns target.exe, then exercises every engine feature against it.
#include "../src/core/AddressExpr.h"
#include "../src/core/Benchmark.h"
#include "../src/core/FreezeService.h"
#include "../src/core/PatternScan.h"
#include "../src/core/PointerScanner.h"
#include "../src/core/Process.h"
#include "../src/core/ScanSession.h"
#include "../src/core/SmartScan.h"
#include "../src/core/Guard.h"
#include "../src/core/I18n.h"

#include <windows.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>

using namespace sieve;

static int g_fail = 0, g_pass = 0;
#define CHECK(cond, msg) do { if (cond) { ++g_pass; printf("  PASS  %s\n", msg); } else { ++g_fail; printf("  FAIL  %s\n", msg); } } while (0)

static HANDLE g_in = nullptr, g_out = nullptr;

static std::string ReadLine() {
    std::string s;
    char c;
    DWORD n;
    while (ReadFile(g_out, &c, 1, &n, nullptr) && n == 1) {
        if (c == '\n') break;
        if (c != '\r') s.push_back(c);
    }
    return s;
}

static std::string Send(const std::string& cmd) {
    std::string line = cmd + "\n";
    DWORD n;
    WriteFile(g_in, line.data(), (DWORD)line.size(), &n, nullptr);
    return ReadLine();
}

static void Wait(Job& j) { while (j.Busy()) Sleep(2); j.Join(); }

static bool Listed(const ScanSession& s, uint64_t addr) {
    for (auto& r : s.Listed()) if (s.AddressOf(r) == addr) return true;
    return false;
}

static ScanRequest Req(ValueType t, ScanMode m, const std::string& a = "", const std::string& b = "") {
    ScanRequest r;
    r.type = t;
    r.mode = m;
    r.a = a;
    r.b = b;
    r.alignment = DefaultAlignment(t);
    return r;
}

static void RunScan(ScanSession& s, Process& p, Job& j, const ScanRequest& r, bool first, const char* label) {
    std::string err;
    bool ok = first ? s.StartFirst(p, r, j, &err) : s.StartNext(p, r, j, &err);
    if (!ok) { printf("  scan error: %s\n", err.c_str()); return; }
    Wait(j);
    printf("  [%s] %s -> %" PRIu64 " hits, %.0f ms, %.1f MB\n", label, ScanModeName(r.mode), s.Count(), s.LastMs(),
           s.MemoryBytes() / 1048576.0);
}

int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    const char* targetPath = argc > 1 ? argv[1] : "target.exe";

    // ---- spawn target with stdin/stdout pipes ------------------------------------------------
    SECURITY_ATTRIBUTES sa{ sizeof(sa), nullptr, TRUE };
    HANDLE inR, inW, outR, outW;
    CreatePipe(&inR, &inW, &sa, 0);
    CreatePipe(&outR, &outW, &sa, 0);
    SetHandleInformation(inW, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(outR, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = inR;
    si.hStdOutput = outW;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi{};
    std::string cmdline = std::string("\"") + targetPath + "\"";
    if (!CreateProcessA(nullptr, cmdline.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si, &pi)) {
        printf("cannot start target (%lu)\n", GetLastError());
        return 2;
    }
    CloseHandle(inR);
    CloseHandle(outW);
    g_in = inW;
    g_out = outR;

    std::string ready = ReadLine();
    unsigned long pid = 0;
    void *pInt, *pHp, *pSpeed, *pD, *pStatic, *pRoot, *pW, *pA, *pSig;
    if (sscanf(ready.c_str(), "READY %lu %p %p %p %p %p %p %p %p %p", &pid, &pInt, &pHp, &pSpeed, &pD, &pStatic, &pRoot, &pW, &pA, &pSig) != 10) {
        printf("bad handshake: %s\n", ready.c_str());
        return 2;
    }
    const uint64_t aInt = (uint64_t)pInt, aHp = (uint64_t)pHp, aSpeed = (uint64_t)pSpeed, aD = (uint64_t)pD,
                   aStatic = (uint64_t)pStatic, aRoot = (uint64_t)pRoot, aW = (uint64_t)pW, aA = (uint64_t)pA, aSig = (uint64_t)pSig;
    printf("target pid %lu  heapInt=%llX hp=%llX root=%llX\n", pid, (unsigned long long)aInt, (unsigned long long)aHp, (unsigned long long)aRoot);

    Process proc;
    std::string err;
    printf("\n== attach\n");
    CHECK(proc.Open(pid, &err), "open process");
    auto mods = proc.Modules();
    printf("  modules: %zu, main=%s\n", mods.size(), proc.MainModule() ? ToUtf8(proc.MainModule()->name).c_str() : "?");
    CHECK(!mods.empty(), "module list");
    CHECK(proc.FormatAddress(aStatic).find("target.exe+") == 0, "static address formats as target.exe+offset");
    auto regions = QueryRegions(proc, RegionFilter::ForValues());
    printf("  writable regions: %zu (%.1f MB)\n", regions.size(), TotalSize(regions) / 1048576.0);

    Job job;
    ScanSession scan;

    printf("\n== exact / increased-by\n");
    RunScan(scan, proc, job, Req(ValueType::I32, ScanMode::Exact, "12345"), true, "i32");
    CHECK(Listed(scan, aInt), "first scan finds heapInt (12345)");
    Send("inc");
    RunScan(scan, proc, job, Req(ValueType::I32, ScanMode::IncreasedBy, "5"), false, "i32");
    CHECK(Listed(scan, aInt), "increased-by 5 keeps heapInt");
    RunScan(scan, proc, job, Req(ValueType::I32, ScanMode::Exact, "12350"), false, "i32");
    CHECK(Listed(scan, aInt) && scan.Count() <= 5, "exact 12350 narrows to heapInt");
    {
        uint8_t prev[4];
        bool ok = false;
        for (auto& r : scan.Listed())
            if (scan.AddressOf(r) == aInt && scan.PreviousValue(r, prev)) ok = *(int32_t*)prev == 12350;
        CHECK(ok, "previous value stored");
    }

    printf("\n== unknown initial value / decreased\n");
    RunScan(scan, proc, job, Req(ValueType::I32, ScanMode::Unknown), true, "i32");
    CHECK(Listed(scan, aHp) || scan.Count() > ScanSession::kMaxListed, "unknown scan covers hp");
    Send("hit");
    RunScan(scan, proc, job, Req(ValueType::I32, ScanMode::Decreased), false, "i32");
    Send("hit");
    RunScan(scan, proc, job, Req(ValueType::I32, ScanMode::DecreasedBy, "7"), false, "i32");
    RunScan(scan, proc, job, Req(ValueType::I32, ScanMode::Unchanged), false, "i32");
    CHECK(Listed(scan, aHp), "decreased / decreased-by 7 / unchanged finds hp");
    RunScan(scan, proc, job, Req(ValueType::I32, ScanMode::Between, "760", "765"), false, "i32");
    CHECK(Listed(scan, aHp), "between 760..765 keeps hp (763)");
    {
        const uint64_t before = scan.Count();
        RunScan(scan, proc, job, Req(ValueType::I32, ScanMode::Exact, "1"), false, "i32");
        CHECK(scan.Count() == 0 && scan.CanUndo(), "a wrong next scan empties the list");
        scan.Undo();
        CHECK(scan.Count() == before && Listed(scan, aHp), "undo restores the previous candidates");
    }

    printf("\n== floats, strings, 1-byte, 8-byte\n");
    RunScan(scan, proc, job, Req(ValueType::F32, ScanMode::Exact, "100.5"), true, "f32");
    CHECK(Listed(scan, aSpeed), "float 100.5");
    RunScan(scan, proc, job, Req(ValueType::F64, ScanMode::Exact, "3.14159"), true, "f64");
    CHECK(Listed(scan, aD), "double 3.14159");
    RunScan(scan, proc, job, Req(ValueType::StrW, ScanMode::Exact, "SieveTestPlayer"), true, "wstr");
    CHECK(Listed(scan, aW), "UTF-16 text");
    {
        ScanRequest r = Req(ValueType::StrA, ScanMode::Exact, "hello SIEVE");
        r.caseSensitive = false;
        RunScan(scan, proc, job, r, true, "str");
        CHECK(Listed(scan, aA), "UTF-8 text, case-insensitive");
        RunScan(scan, proc, job, Req(ValueType::StrA, ScanMode::Unchanged), false, "str");
        CHECK(Listed(scan, aA), "text unchanged");
    }
    {
        ScanRequest r = Req(ValueType::I32, ScanMode::Exact, "1092");   // 4242 = 0x1092
        r.hex = true;
        RunScan(scan, proc, job, r, true, "i32 hex");
        CHECK(Listed(scan, aStatic), "hex input finds static 4242");
    }
    RunScan(scan, proc, job, Req(ValueType::U8, ScanMode::Exact, "0"), true, "u8 zeros (dense path)");
    CHECK(scan.Count() > 1000, "dense block storage handles huge hit counts");
    RunScan(scan, proc, job, Req(ValueType::U8, ScanMode::Unchanged), false, "u8");
    CHECK(scan.Count() > 0, "dense next scan");

    printf("\n== write / freeze\n");
    {
        int32_t v = 999;
        CHECK(proc.Write(aInt, &v, 4), "write heapInt");
        std::string r = Send("show");
        printf("  %s\n", r.c_str());
        CHECK(r.rfind("VAL 999 ", 0) == 0, "target sees 999");

        FreezeService freeze(proc);
        freeze.SetIntervalMs(5);
        freeze.Start();
        std::vector<uint8_t> bytes(4);
        int32_t hpLock = 500;
        memcpy(bytes.data(), &hpLock, 4);
        freeze.Set(1, AddressExpr::Absolute(aHp), bytes);
        Sleep(60);
        Send("hit");
        Sleep(60);
        r = Send("show");
        printf("  %s\n", r.c_str());
        int a, b;
        double c;
        int d;
        sscanf(r.c_str(), "VAL %d %d %lf %d", &a, &b, &c, &d);
        CHECK(b == 500, "freeze holds hp at 500");
        freeze.Stop();
    }

    printf("\n== AOB\n");
    {
        auto pat = Pattern::Parse("DE AD BE EF ?? 37 C0 DE", &err);
        CHECK(pat.has_value(), "pattern parses");
        Job j;
        std::vector<uint64_t> hits;
        j.Start([&](Job& jj) { hits = FindPattern(proc, *pat, RegionFilter::ForCode(), 100, &jj); });
        Wait(j);
        printf("  %zu hits\n", hits.size());
        CHECK(std::find(hits.begin(), hits.end(), aSig) != hits.end(), "AOB finds signature in .rdata");
        auto pat2 = Pattern::Parse("DEADBEEF??37", &err);
        CHECK(pat2 && pat2->Size() == 6 && pat2->mask[4] == 0, "compact pattern syntax");
    }

    printf("\n== address expressions\n");
    {
        auto e = AddressExpr::Parse("target.exe+" + Hex(aStatic - proc.FindModule("target.exe")->base));
        uint64_t a = 0;
        CHECK(e && e->Resolve(proc, a) && a == aStatic, "module+offset resolves");
        auto chain = AddressExpr::Parse("\"target.exe\"+" + Hex(aRoot - proc.FindModule("target.exe")->base) + " -> 10 -> 28");
        CHECK(chain && chain->Resolve(proc, a) && a == aHp, "pointer chain resolves to hp");
        auto neg = AddressExpr::Parse("my-game.exe+10 -> -8 -> 4");
        CHECK(neg && neg->module == "my-game.exe" && neg->offsets.size() == 2 && neg->offsets[0] == -8, "negative offsets & dashes in names");
        CHECK(neg && AddressExpr::Parse(neg->ToString()) && *AddressExpr::Parse(neg->ToString()) == *neg, "round trip");
    }

    printf("\n== pointer scan\n");
    {
        PointerScanner ps;
        PointerScanConfig cfg;
        cfg.target = aHp;
        cfg.maxDepth = 3;
        cfg.maxOffset = 0x200;
        Job j;
        j.Start([&](Job& jj) { ps.Run(proc, cfg, &jj, &err); });
        Wait(j);
        printf("  %s\n", j.Status().c_str());
        const uint64_t rootOff = aRoot - proc.FindModule("target.exe")->base;
        auto has = [&] {
            for (auto& e : ps.Results())
                if (ToLowerAscii(e.module) == "target.exe" && e.base == rootOff && e.offsets.size() == 2 && e.offsets[0] == 0x10 && e.offsets[1] == 0x28)
                    return true;
            return false;
        };
        CHECK(has(), "finds target.exe+g_root -> 10 -> 28");
        for (size_t i = 0; i < std::min<size_t>(3, ps.Results().size()); ++i) printf("    %s\n", ps.Results()[i].ToString().c_str());

        std::string moved = Send("realloc");
        void* nhp = nullptr;
        sscanf(moved.c_str(), "MOVED %p", &nhp);
        printf("  hp moved to %llX\n", (unsigned long long)(uint64_t)nhp);
        size_t before = ps.Results().size();
        ps.Rescan(proc, (uint64_t)nhp, nullptr);
        printf("  rescan %zu -> %zu\n", before, ps.Results().size());
        CHECK(has(), "path survives reallocation (rescan)");
    }

    printf("\n== guard (Safe by Design)\n");
    {
        CHECK(GuardClassifyModules({ L"kernel32.dll", L"EasyAntiCheat_x64.dll" }).reason == GuardReason::AntiCheatLoaded, "EasyAntiCheat module blocks");
        CHECK(GuardClassifyModules({ L"BEClient_x64.dll" }).what == "BattlEye", "BattlEye module is named");
        CHECK(GuardClassifyModules({ L"ntdll.dll", L"d3d11.dll", L"target.exe" }).level == GuardLevel::Allow, "ordinary modules are allowed");
        CHECK(GuardClassifyName(L"lsass.exe").reason == GuardReason::SystemProcess, "lsass is a system process");
        CHECK(GuardClassifyName(L"MsMpEng.exe").reason == GuardReason::SecurityProduct, "Defender is protected");
        CHECK(GuardClassifyName(L"RobloxPlayerBeta.exe").reason == GuardReason::OnlineGame, "Roblox is an online game");
        CHECK(GuardClassifyName(L"C:\\Games\\VALORANT.exe").reason == GuardReason::OnlineGame, "matches by file name in a path");
        CHECK(GuardClassifyName(L"target.exe").level == GuardLevel::Allow, "the test game is allowed");
        // A game folder that ships EasyAntiCheat: warn while it's off, block when its service runs.
        wchar_t tmp[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        const std::wstring root = std::wstring(tmp) + L"sieve_guard_test";
        CreateDirectoryW(root.c_str(), nullptr);
        CreateDirectoryW((root + L"\\Binaries").c_str(), nullptr);
        CreateDirectoryW((root + L"\\EasyAntiCheat").c_str(), nullptr);
        const std::wstring exe = root + L"\\Binaries\\game.exe";
        const GuardResult off = GuardClassifyFolder(exe, { L"explorer.exe" });
        const GuardResult on = GuardClassifyFolder(exe, { L"explorer.exe", L"easyanticheat_eos.exe" });
        CHECK(off.level == GuardLevel::Warn && off.what == "EasyAntiCheat", "shipped but not running: warn");
        CHECK(on.Blocked() && on.reason == GuardReason::AntiCheatRunning, "shipped and running: block");
        RemoveDirectoryW((root + L"\\EasyAntiCheat").c_str());
        RemoveDirectoryW((root + L"\\Binaries").c_str());
        RemoveDirectoryW(root.c_str());
        CHECK(GuardCheckBeforeOpen(GetCurrentProcessId(), L"engine_test.exe", L"").reason == GuardReason::Self, "Sieve never attaches to itself");
        CHECK(GuardCheckBeforeOpen(pid, L"target.exe", L"").level == GuardLevel::Allow, "target passes the pre-open check");
        CHECK(GuardCheckModules(proc).level == GuardLevel::Allow, "target's modules pass");
    }

    printf("\n== safety (guard precision, I18n)\n");
    {
        // --- guard: anchored, case-insensitive patterns
        CHECK(GuardClassifyModules({ L"X3.XEM" }).what == "XIGNCODE3" && GuardClassifyModules({ L"C:\\G\\xcorona_x64.xem" }).what == "XIGNCODE3",
              "XIGNCODE modules (*.xem) block");
        CHECK(GuardClassifyModules({ L"npggNT64.des" }).what == "nProtect GameGuard" && GuardClassifyModules({ L"ACE-CSI64.dll" }).what == "Anti-Cheat Expert" &&
                  GuardClassifyModules({ L"mhypbase.dll" }).what == "HoYoProtect",
              "GameGuard / ACE / HoYoProtect modules block");
        CHECK(GuardClassifyModules({ L"x3.xem.bak", L"gamemonitor.dll", L"notbeclient.dll", L"my_easyanticheat.dll", L"acer.dll", L"" }).level ==
                  GuardLevel::Allow,
              "lookalike module names are allowed (no substring matches)");
        CHECK(GuardClassifyName(L"SGuardSvc64.exe").what == "Anti-Cheat Expert" && GuardClassifyName(L"vgc.exe").what == "Riot Vanguard" &&
                  GuardClassifyName(L"FACEITService.exe").what == "FACEIT" && GuardClassifyName(L"eseaclient.exe").what == "ESEA",
              "anti-cheat service processes are protected");
        CHECK(GuardClassifyName(L"C:/Windows/System32/LSASS.EXE").reason == GuardReason::SystemProcess &&
                  GuardClassifyName(L"\\\\?\\C:\\Windows\\System32\\csrss.exe").reason == GuardReason::SystemProcess,
              "system names match with forward slashes, device prefix and any case");
        CHECK(GuardClassifyName(L"mylsass.exe").level == GuardLevel::Allow && GuardClassifyName(L"lsass.exe.bak").level == GuardLevel::Allow &&
                  GuardClassifyName(L"").level == GuardLevel::Allow && GuardClassifyName(L"C:\\Games\\").level == GuardLevel::Allow,
              "near-miss names are allowed");

        // --- guard: folder walk stops at shared folders (no false positives from AC service installs)
        wchar_t tmp[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        const std::wstring root = std::wstring(tmp) + L"sieve_guard_test2";
        const std::wstring pf = root + L"\\Program Files (x86)", roam = root + L"\\Roaming", game = root + L"\\Hoyo Game";
        for (const std::wstring& d : { root, pf, pf + L"\\EasyAntiCheat", pf + L"\\Some Game", roam, roam + L"\\EasyAntiCheat", roam + L"\\itch",
                                       roam + L"\\itch\\apps", roam + L"\\itch\\apps\\game", game, game + L"\\EAC Game", game + L"\\EAC Game\\EasyAntiCheat" })
            CreateDirectoryW(d.c_str(), nullptr);
        FILE* hf = _wfopen((game + L"\\HoYoKProtect.sys").c_str(), L"wb");
        if (hf) fclose(hf);
        CHECK(GuardClassifyFolder(pf + L"\\Some Game\\game.exe", { L"easyanticheat.exe" }).level == GuardLevel::Allow,
              "a game next to Program Files\\EasyAntiCheat is not flagged");
        CHECK(GuardClassifyFolder(roam + L"\\itch\\apps\\game\\game.exe", { L"easyanticheat.exe" }).level == GuardLevel::Allow,
              "a game under AppData next to EasyAntiCheat logs is not flagged");
        const GuardResult hoyo = GuardClassifyFolder(game + L"\\game.exe", {});
        CHECK(hoyo.level == GuardLevel::Warn && hoyo.what == "HoYoProtect", "a shipped HoYoKProtect.sys warns");
        CHECK(GuardClassifyFolder(game + L"\\EAC Game\\game.exe", { L"EasyAntiCheat_EOS.exe" }).reason == GuardReason::AntiCheatRunning,
              "running-service names match in any case");
        DeleteFileW((game + L"\\HoYoKProtect.sys").c_str());
        for (const std::wstring& d : { game + L"\\EAC Game\\EasyAntiCheat", game + L"\\EAC Game", game, roam + L"\\itch\\apps\\game", roam + L"\\itch\\apps",
                                       roam + L"\\itch", roam + L"\\EasyAntiCheat", roam, pf + L"\\Some Game", pf + L"\\EasyAntiCheat", pf, root })
            RemoveDirectoryW(d.c_str());

        // --- guard: an empty name/path from a stale list is looked up from the pid
        CHECK(GuardCheckBeforeOpen(pid, L"", L"").level == GuardLevel::Allow, "pre-open check with no name still allows the target");
        {
            wchar_t img[MAX_PATH * 2];
            DWORD len = MAX_PATH * 2;
            QueryFullProcessImageNameW(pi.hProcess, 0, img, &len);
            const std::wstring dir = std::wstring(tmp) + L"sieve_guard_test3", copy = dir + L"\\VALORANT.exe";
            CreateDirectoryW(dir.c_str(), nullptr);
            bool blocked = false;
            if (CopyFileW(img, copy.c_str(), FALSE)) {
                SECURITY_ATTRIBUTES sa2{ sizeof(sa2), nullptr, TRUE };
                HANDLE r2, w2;
                CreatePipe(&r2, &w2, &sa2, 0);
                SetHandleInformation(w2, HANDLE_FLAG_INHERIT, 0);
                HANDLE nul = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa2, OPEN_EXISTING, 0, nullptr);
                STARTUPINFOW si2{};
                si2.cb = sizeof(si2);
                si2.dwFlags = STARTF_USESTDHANDLES;
                si2.hStdInput = r2;
                si2.hStdOutput = nul;
                si2.hStdError = nul;
                PROCESS_INFORMATION p2{};
                std::wstring cl = L"\"" + copy + L"\"";
                if (CreateProcessW(nullptr, cl.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si2, &p2)) {
                    Sleep(300);
                    const GuardResult g = GuardCheckBeforeOpen(p2.dwProcessId, L"", L"");
                    blocked = g.reason == GuardReason::OnlineGame && g.what == "VALORANT";
                    CloseHandle(w2);
                    w2 = nullptr;
                    if (WaitForSingleObject(p2.hProcess, 3000) != WAIT_OBJECT_0) TerminateProcess(p2.hProcess, 0);
                    CloseHandle(p2.hProcess);
                    CloseHandle(p2.hThread);
                }
                CloseHandle(r2);
                if (w2) CloseHandle(w2);
                CloseHandle(nul);
            }
            CHECK(blocked, "pre-open check finds the real image name when the list entry is empty");
            DeleteFileW(copy.c_str());
            RemoveDirectoryW(dir.c_str());
        }

        // --- I18n
        CHECK(I18nSelfCheck().empty(), "every English entry has the same printf conversions as its Korean source");
        {
            const Lang was = Language();
            SetLanguage(Lang::En);
            const bool ones = Tf("스레드 %d개", 1) == "1 thread" && Tf("스레드 %d개", 11) == "11 threads" &&
                              Tf("스레드 %d개", 21) == "21 threads" && Tf("후보 %s개", "1") == "1 candidate";
            SetLanguage(was);
            CHECK(ones, "English counts use the singular after a lone 1");
        }
        const std::string longArg(5000, 'x');
        CHECK(Tf("%s", longArg.c_str()).size() == 5000 && Tf("%s은(는) 보안 프로그램이라 연결하지 않아요.", longArg.c_str()).size() > 5000,
              "Tf formats strings longer than its stack buffer");
        SetLanguage(Lang::En);
        std::atomic<int> wrong{ 0 };
        std::vector<std::thread> pool;
        for (int k = 0; k < 4; ++k)
            pool.emplace_back([&wrong, k] {
                for (int i = 0; i < 3000; ++i) {
                    const std::string id = "안티치트##t" + std::to_string((i + k) % 50);
                    const char* r = T(id.c_str());
                    if (std::string(r) != "Anti-cheat" + id.substr(id.find("##"))) ++wrong;
                }
            });
        for (auto& th : pool) th.join();
        const char* a1 = T("안티치트##stable");
        const char* a2 = T("안티치트##stable");
        SetLanguage(Lang::Ko);
        CHECK(wrong == 0 && a1 == a2, "T() is thread-safe and keeps translated '##id' strings stable");
    }

    printf("\n== smart scan (auto type)\n");
    {
        std::string norm;
        auto ty = SmartTypesFor("1,500", false, &norm);
        CHECK(norm == "1500" && ty.size() == 3 && ty[0] == ValueType::I32 && ty[1] == ValueType::F32 && ty[2] == ValueType::F64,
              "'1,500' -> int, float, double (thousands separator removed)");
        ty = SmartTypesFor("75,5", false, &norm);
        CHECK(norm == "75.5" && ty.size() == 2 && ty[0] == ValueType::F32, "'75,5' -> float, double");
        ty = SmartTypesFor("Hero", false);
        CHECK(ty.size() == 2 && ty[0] == ValueType::StrA && ty[1] == ValueType::StrW, "text -> UTF-8, UTF-16");
        ty = SmartTypesFor("10000000000", false);
        CHECK(!ty.empty() && ty[0] == ValueType::I64, "too big for 4 bytes -> 8-byte int");
        ty = SmartTypesFor("200", true);
        CHECK(std::find(ty.begin(), ty.end(), ValueType::U8) != ty.end() && std::find(ty.begin(), ty.end(), ValueType::I16) != ty.end(),
              "wide search adds 1- and 2-byte ints");

        int curInt = 0, curHp = 0, curStatic = 0;
        double curSpeed = 0;
        sscanf(Send("show").c_str(), "VAL %d %d %lf %d", &curInt, &curHp, &curSpeed, &curStatic);
        SmartScan smart;
        ScanRequest base = Req(ValueType::I32, ScanMode::Exact, std::to_string(curInt));
        base.filter = RegionFilter::ForValues();
        std::string e;
        CHECK(smart.StartFirst(proc, base, SmartTypesFor(base.a, false), job, &e), "smart first scan starts");
        Wait(job);
        printf("  lanes after first: ");
        for (auto& l : smart.Lanes()) printf("%s=%llu ", ValueTypeTag(l.type), (unsigned long long)l.session->Count());
        printf("\n");
        CHECK(smart.Lanes().size() == 3 && Listed(*smart.Lanes()[0].session, aInt), "int lane holds heapInt");
        Send("inc");
        base.a = std::to_string(curInt + 5);
        CHECK(smart.StartNext(proc, base, job, &e), "smart next scan starts");
        Wait(job);
        CHECK(smart.Lanes()[0].alive && Listed(*smart.Lanes()[0].session, aInt), "int lane keeps heapInt after it changed");
        printf("  alive lanes: %d, total %llu\n", smart.AliveCount(), (unsigned long long)smart.Count());
        CHECK(smart.CanUndo(), "smart scan can undo a step");
        smart.Undo();
        CHECK(Listed(*smart.Lanes()[0].session, aInt) && smart.AliveCount() >= 1, "undo restores the lanes");
        base.a = "12.5";   // only the int lane is left and "12.5" can't be an int: refused, nothing changes
        const bool started = smart.StartNext(proc, base, job, &e);
        if (started) Wait(job);
        CHECK(!started && smart.Lanes()[0].alive && Listed(*smart.Lanes()[0].session, aInt), "a value no lane can hold is refused, not applied");

        SmartScan fs;
        ScanRequest fb = Req(ValueType::F32, ScanMode::Exact, "100.5");
        fb.filter = RegionFilter::ForValues();
        CHECK(fs.StartFirst(proc, fb, SmartTypesFor("100.5", false), job, &e), "smart float scan starts");
        Wait(job);
        CHECK(Listed(*fs.Lanes()[0].session, aSpeed), "float lane finds speed (100.5)");
        if (fs.AliveCount() > 1) {   // narrow until only one type is left, then hand it over
            fb.mode = ScanMode::Unchanged;
            for (int k = 0; k < 3 && fs.AliveCount() > 1; ++k) { fs.StartNext(proc, fb, job, &e); Wait(job); }
        }
        ScanSession single;
        ValueType st = ValueType::U8;
        if (fs.AliveCount() == 1) {
            CHECK(fs.TakeSingle(single, st) && st == ValueType::F32 && Listed(single, aSpeed) && !fs.Active(), "single lane hands over as a normal scan");
        } else {
            printf("  (double lane still has hits: %d lanes)\n", fs.AliveCount());
            CHECK(fs.Lanes()[0].alive, "float lane survives");
        }
    }

    printf("\n== core edge cases (scans of this test's own memory)\n");
    {
        Process self;
        CHECK(self.Open(GetCurrentProcessId(), &err), "open self for layout tests");
        Job sj;
        auto Mem = [](size_t n) { return (uint8_t*)VirtualAlloc(nullptr, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); };
        auto At = [](const void* p) { return (uint64_t)(uintptr_t)p; };
        // A request limited to [lo, hi) of this process.
        auto SelfReq = [&](ValueType t, ScanMode m, const void* lo, size_t n, const std::string& a = "", const std::string& b = "") {
            ScanRequest r = Req(t, m, a, b);
            r.filter = RegionFilter::ForValues();
            r.filter.start = (uint64_t)(uintptr_t)lo;
            r.filter.end = r.filter.start + n;
            return r;
        };
        auto Scan = [&](ScanSession& s, const ScanRequest& r, bool first) {
            std::string e;
            const bool ok = first ? s.StartFirst(self, r, sj, &e) : s.StartNext(self, r, sj, &e);
            if (!ok) printf("  scan error: %s\n", e.c_str());
            Wait(sj);
            return ok;
        };

        // values straddling a 4 MiB block boundary (unaligned scan)
        {
            const size_t n = (8u << 20) + 4096;
            uint8_t* m = Mem(n);
            const int32_t v = 0x5EED1234;
            memcpy(m + (4u << 20) - 2, &v, 4);
            ScanSession s;
            ScanRequest r = SelfReq(ValueType::I32, ScanMode::Exact, m, n, std::to_string(v));
            r.alignment = 1;
            Scan(s, r, true);
            CHECK(s.Count() == 1 && Listed(s, At(m) + (4u << 20) - 2), "value straddling a 4 MiB block boundary (first scan)");
            Scan(s, SelfReq(ValueType::I32, ScanMode::Unchanged, m, n), false);
            const int32_t w = v + 3;
            memcpy(m + (4u << 20) - 2, &w, 4);
            Scan(s, SelfReq(ValueType::I32, ScanMode::IncreasedBy, m, n, "3"), false);
            CHECK(s.Count() == 1 && Listed(s, At(m) + (4u << 20) - 2), "... and in next scans");
            VirtualFree(m, 0, MEM_RELEASE);
        }

        // a double straddling two touching regions with different protection
        {
            uint8_t* m = Mem(8192);
            DWORD old;
            VirtualProtect(m + 4096, 4096, PAGE_EXECUTE_READWRITE, &old);
            const double d = 1234.5678;
            memcpy(m + 4092, &d, 8);
            ScanSession s;
            Scan(s, SelfReq(ValueType::F64, ScanMode::Exact, m, 8192, "1234.5678"), true);
            CHECK(s.Count() == 1 && Listed(s, At(m) + 4092), "value straddling a region boundary");
            const uint8_t sig[] = { 0xC3, 0x5A, 0x99, 0x17, 0x42, 0xE1 };
            memcpy(m + 4093 - 8, sig, sizeof(sig));   // well before: a second hit inside one region
            memcpy(m + 4093, sig, sizeof(sig));
            RegionFilter f = RegionFilter::ForValues();
            f.start = At(m);
            f.end = At(m) + 8192;
            auto pat = Pattern::Parse("C3 5A ?? 17 42 E1");
            const auto hits = FindPattern(self, *pat, f, 10, nullptr);
            CHECK(hits.size() == 2 && hits[1] == At(m) + 4093, "byte pattern straddling a region boundary");
            VirtualFree(m, 0, MEM_RELEASE);
        }

        // range start that isn't aligned: slots stay aligned to the address, not the range
        {
            uint8_t* m = Mem(4096);
            const int32_t v = 0x2468ACE0;
            memcpy(m + 8, &v, 4);
            ScanSession s;
            Scan(s, SelfReq(ValueType::I32, ScanMode::Exact, m + 1, 4095, std::to_string(v)), true);
            CHECK(s.Count() == 1 && Listed(s, At(m) + 8), "unaligned range start keeps aligned slots");
            VirtualFree(m, 0, MEM_RELEASE);
        }

        // a page that becomes unreadable between scans (sparse and dense blocks)
        {
            uint8_t* m = Mem(3 * 4096);
            const int32_t v = 0x13572468;
            memcpy(m + 100, &v, 4);
            memcpy(m + 4096 + 100, &v, 4);
            memcpy(m + 8192 + 100, &v, 4);
            ScanSession s;
            Scan(s, SelfReq(ValueType::I32, ScanMode::Exact, m, 3 * 4096, std::to_string(v)), true);
            const uint64_t c0 = s.Count();
            DWORD old;
            VirtualProtect(m + 4096, 4096, PAGE_NOACCESS, &old);
            uint8_t probe[4];
            if (self.Read(At(m) + 4096, probe, 4) == 4) {   // Wine reads PAGE_NOACCESS pages of other processes
                printf("  (skipped: this system can still read a PAGE_NOACCESS page)\n");
                VirtualProtect(m + 4096, 4096, PAGE_READWRITE, &old);
                VirtualFree(m, 0, MEM_RELEASE);
            } else {
            Scan(s, SelfReq(ValueType::I32, ScanMode::Unchanged, m, 3 * 4096), false);
            CHECK(c0 == 3 && s.Count() == 2 && !Listed(s, At(m) + 4096 + 100), "sparse: candidates on a page that went unreadable are dropped");
            VirtualProtect(m + 4096, 4096, PAGE_READWRITE, &old);
            ScanSession u;
            Scan(u, SelfReq(ValueType::I32, ScanMode::Unknown, m, 3 * 4096), true);
            const uint64_t u0 = u.Count();
            VirtualProtect(m + 4096, 4096, PAGE_NOACCESS, &old);
            Scan(u, SelfReq(ValueType::I32, ScanMode::Unchanged, m, 3 * 4096), false);
            CHECK(u0 == 3 * 1024 && u.Count() == 2 * 1024, "dense: the unreadable page's slots are dropped, the rest kept");
            VirtualProtect(m + 4096, 4096, PAGE_READWRITE, &old);
            VirtualFree(m, 0, MEM_RELEASE);
            }
        }

        // 2-byte "> 39999" is an unsigned question ((int16_t)39999 would be negative)
        {
            uint8_t* m = Mem(4096);
            for (int i = 0; i < 2048; ++i) { const int16_t x = 100; memcpy(m + i * 2, &x, 2); }
            const uint16_t big = 40000;
            memcpy(m + 600, &big, 2);
            ScanSession s;
            Scan(s, SelfReq(ValueType::I16, ScanMode::Greater, m, 4096, "39999"), true);
            CHECK(s.Count() == 1 && Listed(s, At(m) + 600), "I16 greater than 39999 compares unsigned");
            Scan(s, SelfReq(ValueType::I16, ScanMode::Between, m, 4096, "41000", "39000"), true);
            CHECK(s.Count() == 1 && Listed(s, At(m) + 600), "between with a > b, unsigned range");
            Scan(s, SelfReq(ValueType::I16, ScanMode::Between, m, 4096, "120", "-5"), true);
            CHECK(s.Count() == 2047, "between with a > b, signed");
            VirtualFree(m, 0, MEM_RELEASE);
        }

        // floats: more digits than a float holds, exponent input, NaN
        {
            uint8_t* m = Mem(4096);
            const float pi = 3.14159265358979f;
            const double d1 = 0.0015, d2 = 0.03;
            const float nan = std::nanf(""), one = 1.0f, neg = -1.0f;
            memcpy(m + 0, &pi, 4);
            memcpy(m + 16, &d1, 8);
            memcpy(m + 32, &d2, 8);
            uint8_t* f = m + 2048;   // floats only, away from the doubles' halves
            memcpy(f + 0, &nan, 4);
            memcpy(f + 4, &one, 4);
            memcpy(f + 8, &neg, 4);
            ScanSession s;
            Scan(s, SelfReq(ValueType::F32, ScanMode::Exact, m, 4096, "3.14159265358979"), true);
            CHECK(s.Count() == 1 && Listed(s, At(m)), "float typed with more digits than it holds");
            CHECK(ParseNumber("1.5e-3", ValueType::F64, false).decimals == 4 && ParseNumber("1.5e3", ValueType::F64, false).decimals == 0,
                  "exponent counts toward the typed decimals");
            Scan(s, SelfReq(ValueType::F64, ScanMode::Exact, m, 4096, "1.5e-3"), true);
            CHECK(s.Count() == 1 && Listed(s, At(m) + 16), "'1.5e-3' doesn't also match 0.03");
            Scan(s, SelfReq(ValueType::F32, ScanMode::Greater, f, 2048, "-5"), true);
            const bool g = s.Count() == 511 && !Listed(s, At(f));
            Scan(s, SelfReq(ValueType::F32, ScanMode::Less, f, 2048, "5"), true);
            CHECK(g && s.Count() == 511 && !Listed(s, At(f)), "NaN never passes an ordered compare");
            Scan(s, SelfReq(ValueType::F32, ScanMode::Unknown, f, 2048), true);
            Scan(s, SelfReq(ValueType::F32, ScanMode::Unchanged, f, 2048), false);
            CHECK(Listed(s, At(f)), "NaN is 'unchanged' when its bits are");
            VirtualFree(m, 0, MEM_RELEASE);
        }

        // increased-by across wrap-around
        {
            uint8_t* m = Mem(4096);
            m[1] = 253;
            const int32_t mx = INT32_MAX;
            memcpy(m + 8, &mx, 4);
            ScanSession s;
            Scan(s, SelfReq(ValueType::U8, ScanMode::Exact, m, 4096, "253"), true);
            m[1] = (uint8_t)(m[1] + 5);
            Scan(s, SelfReq(ValueType::U8, ScanMode::IncreasedBy, m, 4096, "5"), false);
            CHECK(s.Count() == 1 && Listed(s, At(m) + 1), "U8 253 + 5 wraps and still counts as increased by 5");
            ScanSession t;
            Scan(t, SelfReq(ValueType::I32, ScanMode::Exact, m, 4096, std::to_string(INT32_MAX)), true);
            const int32_t wrapped = INT32_MIN + 4;
            memcpy(m + 8, &wrapped, 4);
            Scan(t, SelfReq(ValueType::I32, ScanMode::IncreasedBy, m, 4096, "5"), false);
            CHECK(t.Count() == 1 && Listed(t, At(m) + 8), "I32 INT32_MAX + 5 wraps and still counts");
            VirtualFree(m, 0, MEM_RELEASE);
        }

        // UTF-16 case-insensitive at an odd-sized offset inside a page
        {
            uint8_t* m = Mem(4096);
            const wchar_t* w = L"HeLLo SiEvE";
            memcpy(m + 1002, w, wcslen(w) * 2);
            ScanSession s;
            ScanRequest r = SelfReq(ValueType::StrW, ScanMode::Exact, m, 4096, "hello sieve");
            r.caseSensitive = false;
            Scan(s, r, true);
            CHECK(s.Count() == 1 && Listed(s, At(m) + 1002), "UTF-16 case-insensitive");
            VirtualFree(m, 0, MEM_RELEASE);
        }

        // big row list released once a scan narrows; cancel + undo stay consistent
        {
            const size_t n = 8u << 20;
            uint8_t* m = Mem(n);
            const int32_t v = 0x0BADF00D;
            memcpy(m + 4096, &v, 4);
            ScanSession s;
            Scan(s, SelfReq(ValueType::I32, ScanMode::Unknown, m, n), true);
            CHECK(s.Listed().size() == ScanSession::kMaxListed, "unknown scan lists the row cap");
            Scan(s, SelfReq(ValueType::I32, ScanMode::Exact, m, n, std::to_string(v)), false);
            CHECK(s.Count() == 1 && s.MemoryBytes() < (64u << 10), "narrowed session doesn't keep the big row list");
            CHECK(s.CanUndo(), "undo copy kept");
            s.Undo();
            const uint64_t before = s.Count();
            std::string e;
            s.StartNext(self, SelfReq(ValueType::I32, ScanMode::Changed, m, n), sj, &e);
            sj.Cancel();   // usually lands mid-scan; either way the state must stay consistent
            Wait(sj);
            printf("  cancel %s\n", s.LastCancelled() ? "landed" : "came after the scan");
            CHECK(s.Count() <= before && s.CanUndo(), "cancelled next scan leaves a subset of the candidates, undo kept");
            s.Undo();
            CHECK(s.Count() == before, "undo after a cancel restores every candidate");
            VirtualFree(m, 0, MEM_RELEASE);
        }

        // parsing edges
        {
            Number a = ParseNumber("-9223372036854775809", ValueType::I64, false);
            Number b = ParseNumber("-8000000000000000", ValueType::I64, true);
            Number c = ParseNumber("40000", ValueType::I16, false);
            Number d = ParseNumber("18446744073709551615", ValueType::I64, false);
            CHECK(!a.ok && b.ok && b.i == INT64_MIN, "I64 parsing at the signed limit");
            CHECK(c.ok && c.overSigned && !ParseNumber("-1", ValueType::I16, false).overSigned && d.ok && d.overSigned, "unsigned-only values are flagged");
            std::string norm;
            auto ty = SmartTypesFor("1,500.25", false, &norm);
            CHECK(norm == "1500.25" && ty.size() == 2 && ty[0] == ValueType::F32, "'1,500.25' -> 1500.25 (float, double)");
            ty = SmartTypesFor("-9223372036854775808", false);
            CHECK(!ty.empty() && ty[0] == ValueType::I64, "INT64_MIN typed in Smart Scan");
        }

        // ParallelFor / Job survive exceptions
        {
            bool caught = false;
            std::atomic<int> ran{ 0 };
            try {
                ParallelFor(200, [&](size_t i, unsigned) { ++ran; if (i == 10) throw std::bad_alloc(); Sleep(1); });
            } catch (const std::bad_alloc&) {
                caught = true;
            }
            CHECK(caught && ran < 100, "ParallelFor rethrows a worker's exception and stops early");
            Job tj;
            tj.Start([](Job&) { throw std::bad_alloc(); });
            Wait(tj);
            CHECK(!tj.Busy() && !tj.Status().empty(), "a job that throws ends with a status instead of terminating");
        }

        // freeze: no stale write lands after Remove() returns
        {
            uint8_t* m = Mem(4096);
            FreezeService fz(self);
            fz.SetIntervalMs(5);
            fz.Start();
            std::vector<uint8_t> five = { 5, 0, 0, 0 };
            for (int k = 1; k <= 200; ++k) fz.Set(1000 + k, AddressExpr::Absolute(At(m) + 64 + k * 4), five);   // long passes
            int stale = 0;
            for (int i = 0; i < 60; ++i) {
                fz.Set(1, AddressExpr::Absolute(At(m)), { 0xF4, 0x01, 0, 0 });   // 500
                Sleep(i % 7);
                fz.Remove(1);
                const int32_t mine = 123;
                memcpy(m, &mine, 4);
                Sleep(12);
                int32_t now;
                memcpy(&now, m, 4);
                stale += now != 123;
            }
            fz.Stop();
            printf("  stale writes after Remove: %d\n", stale);
            CHECK(stale == 0, "Remove() waits for a pass that already copied the entry");
            VirtualFree(m, 0, MEM_RELEASE);
        }

        // smart scan: one level of undo, like a normal scan
        {
            int curInt = 0;
            sscanf(Send("show").c_str(), "VAL %d", &curInt);
            SmartScan sm;
            ScanRequest base = Req(ValueType::I32, ScanMode::Exact, std::to_string(curInt));
            std::string e;
            sm.StartFirst(proc, base, SmartTypesFor(base.a, false), job, &e);
            Wait(job);
            Send("inc");
            base.a = std::to_string(curInt + 5);
            sm.StartNext(proc, base, job, &e);
            Wait(job);
            Send("inc");
            base.a = std::to_string(curInt + 10);
            sm.StartNext(proc, base, job, &e);
            Wait(job);
            const bool can = sm.CanUndo();
            sm.Undo();
            CHECK(can && !sm.CanUndo() && Listed(*sm.Lanes()[0].session, aInt), "smart scan undo is one level deep");
        }
    }

    printf("\n== target exits mid-session\n");
    {
        SECURITY_ATTRIBUTES sa2{ sizeof(sa2), nullptr, TRUE };
        HANDLE r2, w2, r3, w3;
        CreatePipe(&r2, &w2, &sa2, 0);
        CreatePipe(&r3, &w3, &sa2, 0);
        SetHandleInformation(w2, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(r3, HANDLE_FLAG_INHERIT, 0);
        STARTUPINFOA si2{};
        si2.cb = sizeof(si2);
        si2.dwFlags = STARTF_USESTDHANDLES;
        si2.hStdInput = r2;
        si2.hStdOutput = w3;
        si2.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        PROCESS_INFORMATION pi2{};
        std::string cl = std::string("\"") + targetPath + "\"";
        const bool spawned = CreateProcessA(nullptr, cl.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si2, &pi2) != 0;
        CloseHandle(r2);
        CloseHandle(w3);
        CHECK(spawned, "second target starts");
        if (spawned) {
            std::string line;
            char c;
            DWORD got;
            while (ReadFile(r3, &c, 1, &got, nullptr) && got == 1 && c != '\n') line.push_back(c);
            Process p2;
            CHECK(p2.Open(pi2.dwProcessId, &err), "open second target");
            ScanSession s;
            Job j2;
            ScanRequest r = Req(ValueType::I32, ScanMode::Unknown);
            r.filter = RegionFilter::ForValues();
            s.StartFirst(p2, r, j2, &err);
            Wait(j2);
            const uint64_t before = s.Count();
            TerminateProcess(pi2.hProcess, 0);
            WaitForSingleObject(pi2.hProcess, 5000);
            r.mode = ScanMode::Unchanged;
            const bool started = s.StartNext(p2, r, j2, &err);
            Wait(j2);
            printf("  %s\n", j2.Status().c_str());
            CHECK(before > 0 && started && s.Count() == before && s.LastCancelled(), "next scan after the target exited keeps the candidates");
            r.mode = ScanMode::Unknown;
            s.StartFirst(p2, r, j2, &err);
            Wait(j2);
            CHECK(!s.Active() && s.Count() == 0, "first scan on an exited target finds nothing, no crash");
            CloseHandle(pi2.hProcess);
            CloseHandle(pi2.hThread);
        }
        CloseHandle(w2);
        CloseHandle(r3);
    }

    printf("\n== core2: Unicode case folding, unreadable holes, scan memory\n");
    {
        Process self;
        CHECK(self.Open(GetCurrentProcessId(), &err), "open self");
        Job sj;
        auto Mem = [](size_t n) { return (uint8_t*)VirtualAlloc(nullptr, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); };
        auto At = [](const void* p) { return (uint64_t)(uintptr_t)p; };
        auto Text = [&](ScanSession& s, ValueType t, const std::string& text, const void* lo, size_t n, bool cs, bool first = true) {
            ScanRequest r = Req(t, ScanMode::Exact, text);
            r.caseSensitive = cs;
            r.filter = RegionFilter::ForValues();
            r.filter.start = At(lo);
            r.filter.end = At(lo) + n;
            std::string e;
            if (!(first ? s.StartFirst(self, r, sj, &e) : s.StartNext(self, r, sj, &e))) printf("  scan error: %s\n", e.c_str());
            Wait(sj);
            return s.Count();
        };

        const uint16_t* fold = CaseFoldTable();
        CHECK(fold[L'A'] == L'a' && fold[0xC9] == 0xE9 && fold[0x41F] == 0x43F && fold[0x3A3] == fold[0x3C2] && fold[0x212A] == L'k' &&
                  fold[0xAC00] == 0xAC00 && fold[L'1'] == L'1',
              "fold table: Latin-1, Cyrillic, final sigma, Kelvin sign; Hangul and digits unchanged");

        // UTF-16
        {
            uint8_t* m = Mem(4096);
            const wchar_t* words[] = { L"ÉCOLE", L"ПРИВЕТ", L"ΟΔΌΣ", L"РУССКИЙ", L"Sieve 세이브 Test" };
            const size_t offs[] = { 100, 400, 700, 1000, 1300 };
            for (int i = 0; i < 5; ++i) memcpy(m + offs[i], words[i], wcslen(words[i]) * 2);
            ScanSession s;
            CHECK(Text(s, ValueType::StrW, "école", m, 4096, false) == 1 && Listed(s, At(m) + 100), "UTF-16: 'école' finds 'ÉCOLE'");
            CHECK(Text(s, ValueType::StrW, "ÉcOlE", m, 4096, false, false) == 1, "UTF-16: case-insensitive next scan keeps it");
            CHECK(Text(s, ValueType::StrW, "école", m, 4096, true) == 0, "UTF-16: case-sensitive 'école' doesn't");
            CHECK(Text(s, ValueType::StrW, "привет", m, 4096, false) == 1 && Listed(s, At(m) + 400), "UTF-16: 'привет' finds 'ПРИВЕТ'");
            CHECK(Text(s, ValueType::StrW, "οδός", m, 4096, false) == 1 && Listed(s, At(m) + 700), "UTF-16: Greek with tonos and final sigma");
            CHECK(Text(s, ValueType::StrW, "русский", m, 4096, false) == 1 && Listed(s, At(m) + 1000), "UTF-16: first letter whose cases differ in the low byte");
            CHECK(Text(s, ValueType::StrW, "SIEVE 세이브 TEST", m, 4096, false) == 1 && Listed(s, At(m) + 1300), "UTF-16: ASCII + Hangul, case-insensitive");
            CHECK(Text(s, ValueType::StrW, "SIEVE 세이부 TEST", m, 4096, false) == 0, "UTF-16: a different Hangul syllable doesn't match");
            VirtualFree(m, 0, MEM_RELEASE);
        }
        // UTF-8
        {
            uint8_t* m = Mem(4096);
            const char* words[] = { "ÉCOLE", "ПРИВЕТ", "ΟΔΌΣ", "РУССКИЙ", "Sieve 세이브 Test", "naïve CAFÉ" };
            const size_t offs[] = { 100, 400, 700, 1000, 1300, 1600 };
            for (int i = 0; i < 6; ++i) memcpy(m + offs[i], words[i], strlen(words[i]));
            ScanSession s;
            CHECK(Text(s, ValueType::StrA, "école", m, 4096, false) == 1 && Listed(s, At(m) + 100), "UTF-8: 'école' finds 'ÉCOLE'");
            CHECK(Text(s, ValueType::StrA, "привет", m, 4096, false) == 1 && Listed(s, At(m) + 400), "UTF-8: 'привет' finds 'ПРИВЕТ'");
            CHECK(Text(s, ValueType::StrA, "οδός", m, 4096, false) == 1 && Listed(s, At(m) + 700), "UTF-8: Greek with tonos and final sigma");
            CHECK(Text(s, ValueType::StrA, "русский", m, 4096, false) == 1 && Listed(s, At(m) + 1000), "UTF-8: first letter whose cases have different lead bytes");
            CHECK(Text(s, ValueType::StrA, "sieve 세이브 TEST", m, 4096, false) == 1 && Listed(s, At(m) + 1300), "UTF-8: ASCII + Hangul, case-insensitive");
            CHECK(Text(s, ValueType::StrA, "sieve 세이부 test", m, 4096, false) == 0, "UTF-8: a different Hangul syllable doesn't match");
            CHECK(Text(s, ValueType::StrA, "NAÏVE café", m, 4096, false) == 1 && Listed(s, At(m) + 1600), "UTF-8: mixed accents both ways");
            CHECK(Text(s, ValueType::StrA, "NAÏVE café", m, 4096, true) == 0, "UTF-8: case-sensitive doesn't");
            VirtualFree(m, 0, MEM_RELEASE);
        }

        // AOB across the 4 MiB piece boundary
        {
            const size_t n = (8u << 20) + 4096;
            uint8_t* m = Mem(n);
            const uint8_t sig[] = { 0x51, 0xE7, 0x0B, 0xAA, 0x3C, 0x99, 0x10 };
            memcpy(m + (4u << 20) - 3, sig, sizeof(sig));
            memcpy(m + n - sizeof(sig), sig, sizeof(sig));
            auto pat = Pattern::Parse("51 E7 ?? AA 3C ?? 10");
            const auto hits = FindPatternIn(self, *pat, { Region{ At(m), n, PAGE_READWRITE, MEM_PRIVATE } }, 10, nullptr);
            CHECK(hits.size() == 2 && hits[0] == At(m) + (4u << 20) - 3 && hits[1] == At(m) + n - sizeof(sig), "AOB: match across a 4 MiB piece boundary and at the very end");
            VirtualFree(m, 0, MEM_RELEASE);
        }

        // A free, unreadable address range to build "readable | hole | readable" layouts in.
        uint8_t* hole = nullptr;
        {
            const uint64_t G = 0x10000;
            MEMORY_BASIC_INFORMATION mbi{};
            uint8_t probe[16];
            for (uint64_t a = 0x10000; VirtualQuery((void*)(uintptr_t)a, &mbi, sizeof(mbi)) == sizeof(mbi);) {
                const uint64_t b = (uint64_t)(uintptr_t)mbi.BaseAddress, e = b + mbi.RegionSize;
                const uint64_t y = ((b + G - 1) & ~(G - 1)) + 16 * G;
                if (mbi.State == MEM_FREE && y + 4 * G <= e && self.Read(y + G, probe, sizeof(probe)) == 0) {
                    uint8_t* p0 = (uint8_t*)VirtualAlloc((void*)(uintptr_t)y, G, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                    uint8_t* p2 = (uint8_t*)VirtualAlloc((void*)(uintptr_t)(y + 2 * G), G, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                    if (p0 && p2 && self.Read(y + G, probe, sizeof(probe)) == 0) { hole = p0; break; }
                    if (p0) VirtualFree(p0, 0, MEM_RELEASE);
                    if (p2) VirtualFree(p2, 0, MEM_RELEASE);
                }
                if (e <= a) break;
                a = e;
            }
        }
        if (!hole) {
            printf("  (skipped: no unreadable gap could be set up)\n");
        } else {
            const uint64_t G = 0x10000, y = At(hole);
            memset(hole, 0xFF, G);
            memset(hole + 2 * G, 0xFF, G);
            const uint8_t sig[] = { 0x4E, 0x45, 0x4B, 0x4F, 0x91, 0x27 };
            memcpy(hole + 100, sig, sizeof(sig));
            memcpy(hole + 2 * G + 200, sig, sizeof(sig));
            memcpy(hole + G - 3, sig, 3);   // would run into the hole
            std::vector<uint8_t> buf(3 * G), bad;
            const bool any = ReadTolerant(self, y + 8, 3 * G - 16, buf.data(), bad);
            CHECK(any && bad.size() == 48 && !bad[0] && !bad[15] && bad[16] && bad[31] && !bad[32] && !bad[47] && buf[100 - 8] == 0x4E &&
                      buf[G] == 0 && buf[2 * G - 8] == 0xFF,
                  "ReadTolerant flags only the unreadable pages (unaligned start)");
            CHECK(SpanReadable(bad, y + 8, y + G - 4, 4) && !SpanReadable(bad, y + 8, y + G - 3, 4) && SpanReadable(bad, y + 8, y + 2 * G, 8),
                  "SpanReadable at the hole's edges");

            std::vector<Region> one{ Region{ y, 3 * G, PAGE_READWRITE, MEM_PRIVATE } };
            auto pat = Pattern::Parse("4E 45 4B 4F ?? 27");
            const auto hits = FindPatternIn(self, *pat, one, 10, nullptr);
            CHECK(hits.size() == 2 && hits[0] == y + 100 && hits[1] == y + 2 * G + 200, "AOB: readable pages of a range with a hole are still searched");
            auto zeros = Pattern::Parse("00 00 00 00 ?? 00 00 00");
            CHECK(FindPatternIn(self, *zeros, one, 10, nullptr).empty(), "AOB: nothing matches inside the hole (read as zeros)");

            // values on a page that goes away between scans (sparse and dense blocks)
            uint8_t* mid = (uint8_t*)VirtualAlloc(hole + G, G, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (mid) {
                memset(mid, 0xFF, G);
                const int32_t v = 0x7A11F00D;
                for (uint64_t off : { (uint64_t)64, G + 64, 2 * G + 64 }) memcpy(hole + off, &v, 4);
                auto Req3 = [&](ScanMode md, const std::string& a = "") {
                    ScanRequest r = Req(ValueType::I32, md, a);
                    r.filter = RegionFilter::ForValues();
                    r.filter.start = y;
                    r.filter.end = y + 3 * G;
                    return r;
                };
                ScanSession s;
                s.StartFirst(self, Req3(ScanMode::Exact, std::to_string(v)), sj, &err);
                Wait(sj);
                const uint64_t c0 = s.Count();
                ScanSession u;
                u.StartFirst(self, Req3(ScanMode::Unknown), sj, &err);
                Wait(sj);
                const uint64_t u0 = u.Count();
                VirtualFree(mid, 0, MEM_RELEASE);
                uint8_t probe[4];
                if (self.Read(y + G + 64, probe, 4) == 4) {
                    printf("  (skipped: the released middle is still readable)\n");
                } else {
                    s.StartNext(self, Req3(ScanMode::Unchanged), sj, &err);
                    Wait(sj);
                    CHECK(c0 == 3 && s.Count() == 2 && !Listed(s, y + G + 64), "sparse: candidates on memory that went away are dropped");
                    u.StartNext(self, Req3(ScanMode::Unchanged), sj, &err);
                    Wait(sj);
                    CHECK(u0 == 3 * G / 4 && u.Count() == 2 * G / 4, "dense: the lost pages' slots are dropped, the rest kept");
                }
            }
            VirtualFree(hole, 0, MEM_RELEASE);
            VirtualFree(hole + 2 * G, 0, MEM_RELEASE);
        }

        // address expressions: quoted module names and extreme offsets round-trip
        {
            auto e = AddressExpr::Parse("game.exe+10 -> -8000000000000000 -> 7FFFFFFFFFFFFFFF -> FFFFFFFFFFFFFFFF");
            CHECK(e && e->offsets.size() == 3 && e->offsets[0] == INT64_MIN && e->offsets[1] == INT64_MAX && e->offsets[2] == -1,
                  "offset -8000000000000000 is INT64_MIN (no overflow); FFFFFFFFFFFFFFFF wraps to -1");
            auto r = e ? AddressExpr::Parse(e->ToString()) : std::nullopt;
            CHECK(r && *r == *e && e->ToString().find("-> -8000000000000000") != std::string::npos, "extreme offsets round-trip");
            bool all = true;
            for (const char* name : { "My \"Best\" Game.exe", "a>b.exe", "x->y.dll", "CAFE", "tab\tname.exe", "\"", "\"\"", "plain.exe", " lead.exe" }) {
                AddressExpr a;
                a.module = name;
                a.base = 0x1A2B0;
                a.offsets = { 0x10, -8 };
                auto b = AddressExpr::Parse(a.ToString());
                if (!b || !(*b == a)) { all = false; printf("  no round trip: [%s] -> %s\n", name, a.ToString().c_str()); }
            }
            CHECK(all, "module names with quotes, '>', '->', spaces or hex-looking names round-trip");
            auto q = AddressExpr::Parse("\"My \"\"Best\"\" Game.exe\" + 20 -> 8");
            CHECK(q && q->module == "My \"Best\" Game.exe" && q->base == 0x20 && q->offsets.size() == 1, "\"\" inside quotes reads as one quote");
            CHECK(!AddressExpr::Parse("\"game.exe+10") && !AddressExpr::Parse("\"a\"\"+10"), "unterminated quote is rejected");
        }

        // Dense next scans over big and small regions: a small block must not keep a big scratch
        // buffer (the session used to grow on every "unchanged" scan with nothing eliminated).
        {
            const size_t big = 4u << 20, small = 16u << 10, G = 64u << 10, stride = big + 4 * G;
            const int n = 6;
            uint8_t* arena = (uint8_t*)VirtualAlloc(nullptr, stride * n, MEM_RESERVE, PAGE_READWRITE);
            for (int k = 0; k < n; ++k) {
                uint8_t* b = arena + k * stride;
                VirtualAlloc(b, big, MEM_COMMIT, PAGE_READWRITE);
                VirtualAlloc(b + big + G, small, MEM_COMMIT, PAGE_READWRITE);
                VirtualAlloc(b + big + 2 * G, small, MEM_COMMIT, PAGE_READWRITE);
                for (size_t i = 0; i < big; i += 64) b[i] = (uint8_t)i;
            }
            auto ReqA = [&](ScanMode md) {
                ScanRequest r = Req(ValueType::I32, md);
                r.filter = RegionFilter::ForValues();
                r.filter.start = At(arena);
                r.filter.end = At(arena) + stride * n;
                return r;
            };
            ScanSession s;
            s.StartFirst(self, ReqA(ScanMode::Unknown), sj, &err);
            Wait(sj);
            const uint64_t m0 = s.MemoryBytes(), c0 = s.Count();
            for (int k = 0; k < 3; ++k) { s.StartNext(self, ReqA(ScanMode::Unchanged), sj, &err); Wait(sj); }
            printf("  session %.1f MB after unknown, %.1f MB after 3 unchanged\n", m0 / 1048576.0, s.MemoryBytes() / 1048576.0);
            CHECK(c0 == (uint64_t)n * (big + 2 * small) / 4 && s.Count() == c0 && s.MemoryBytes() <= m0 + (256u << 10),
                  "dense next scans don't grow the session (mixed block sizes)");
            VirtualFree(arena, 0, MEM_RELEASE);
        }
    }

    printf("\n== benchmark (read-only on the target)\n");
    {
        const std::string before = Send("show");
        Job bj;
        std::vector<BenchResult> res;
        bj.Start([&](Job& j) { res = RunEngineBenchmark(proc, j); });
        while (bj.Busy()) Sleep(10);
        bj.Join();
        bool allOk = res.size() == 6;
        for (auto& r : res) {
            printf("  %-8s %10.2f %-8s %s %s\n", r.key.c_str(), r.value, r.unit.c_str(), r.detail.c_str(), r.error.c_str());
            allOk &= r.ok && r.value > 0;
        }
        CHECK(allOk, "all 6 engine benchmarks ran");
        CHECK(Send("show") == before, "benchmark did not change any target value");
        BenchRun run{ "test", "target.exe", res };
        CHECK(AppendBenchHistory(run) && !LoadBenchHistory().empty() && FindResult(LoadBenchHistory()[0], "scan1"), "benchmark history saved");
        const SystemInfo si = QuerySystemInfo();
        printf("  system: %s · %u threads · %s RAM · %s\n", si.cpu.c_str(), si.logicalCores, FormatBytes(si.ramTotal).c_str(), si.os.c_str());
        CHECK(si.logicalCores > 0 && si.ramTotal > 0, "system info");
    }

    WaitForSingleObject(pi.hProcess, 3000);
    printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
