// sieve_cli.cpp : a minimal console front end for the Sieve engine — Smart Scan a value in a
// running program, narrow it down as the value changes, then write or keep the one you find.
// It applies the same Safe by Design guard as the Sieve app before and after attaching.
//
//   sieve_cli <process name or pid>
//   > find 1500          first scan (Smart Scan: int / float / double together)
//   > next 1450          narrow with the new value      > up | down | changed | same
//   > list               show candidates                > write 2 99999   (row 2 = 99999)
//   > undo | new | quit
#include "../src/core/Guard.h"
#include "../src/core/I18n.h"
#include "../src/core/Process.h"
#include "../src/core/SmartScan.h"

#include <windows.h>
#include <cstdio>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

using namespace sieve;

static std::wstring Widen(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n);
    return w;
}
static std::string Narrow(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

static void Wait(Job& j) {
    float last = -1;
    while (j.Busy()) {
        const float p = j.Progress();
        if (p - last >= 0.1f) { printf("  %3d%%\r", (int)(p * 100)); fflush(stdout); last = p; }
        Sleep(20);
    }
    j.Join();
    printf("\r  %-40s\n", j.Status().c_str());
}

// The session the rows come from: the only Smart Scan lane left, or the plain scan.
struct Candidates {
    std::vector<uint64_t> addr;
    std::vector<ValueType> type;
    std::vector<size_t> size;
};

static Candidates Collect(SmartScan& smart, ScanSession& plain, size_t max) {
    Candidates c;
    auto take = [&](const ScanSession& s) {
        for (const ResultRef& r : s.Listed()) {
            if (c.addr.size() >= max) return;
            c.addr.push_back(s.AddressOf(r));
            c.type.push_back(s.Type());
            c.size.push_back(s.ValueSize());
        }
    };
    if (smart.Active()) { for (auto& l : smart.Lanes()) if (l.alive) take(*l.session); }
    else if (plain.Active()) take(plain);
    return c;
}

int main(int argc, char** argv) {
    SetConsoleOutputCP(CP_UTF8);
    SetLanguage(LanguageFromSetting("auto"));
    if (argc < 2) { printf("usage: sieve_cli <process name or pid>\n"); return 2; }

    // ---- pick the process -------------------------------------------------------------------
    const std::wstring want = Widen(argv[1]);
    const uint32_t wantPid = (uint32_t)wcstoul(want.c_str(), nullptr, 10);
    ProcessEntry target;
    for (const ProcessEntry& e : Process::List())
        if ((wantPid && e.pid == wantPid) || (!wantPid && _wcsicmp(e.name.c_str(), want.c_str()) == 0)) { target = e; break; }
    if (!target.pid) { printf("process not found: %s\n", argv[1]); return 1; }

    // ---- Safe by Design: refuse anti-cheat / online games / system / security processes --------
    GuardResult g = GuardCheckBeforeOpen(target.pid, target.name, target.path);
    if (g.Blocked()) { printf("refused: %s\n", GuardMessage(g).c_str()); return 1; }
    if (g.level == GuardLevel::Warn) printf("warning: %s\n", GuardMessage(g).c_str());

    Process proc;
    std::string err;
    if (!proc.Open(target.pid, &err)) { printf("open failed: %s\n", err.c_str()); return 1; }
    g = GuardCheckModules(proc);
    if (g.Blocked()) { printf("refused: %s\n", GuardMessage(g).c_str()); return 1; }
    printf("attached to %s (pid %u, %s)\n", Narrow(target.name).c_str(), target.pid, proc.Is32() ? "32-bit" : "64-bit");

    SmartScan smart;
    ScanSession plain;
    Job job;
    ScanRequest req;
    req.filter = RegionFilter::ForValues();

    std::string line;
    while (printf("> "), fflush(stdout), std::getline(std::cin, line)) {
        std::istringstream in(line);
        std::string cmd, a, b;
        in >> cmd >> a >> b;
        if (cmd.empty()) continue;
        if (cmd == "quit" || cmd == "q") break;

        if (cmd == "find") {
            smart.Reset();
            plain.Reset();
            std::string norm;
            const auto types = SmartTypesFor(a, false, &norm);
            req.a = norm;
            req.mode = ScanMode::Exact;
            if (!smart.StartFirst(proc, req, types, job, &err)) { printf("  %s\n", err.c_str()); continue; }
            Wait(job);
        } else if (cmd == "next" || cmd == "up" || cmd == "down" || cmd == "changed" || cmd == "same") {
            req.mode = cmd == "next" ? ScanMode::Exact : cmd == "up" ? ScanMode::Increased : cmd == "down" ? ScanMode::Decreased
                     : cmd == "changed" ? ScanMode::Changed : ScanMode::Unchanged;
            std::string norm = a;
            SmartTypesFor(a, false, &norm);
            req.a = norm;
            const bool ok = smart.Active() ? smart.StartNext(proc, req, job, &err) : plain.StartNext(proc, req, job, &err);
            if (!ok) { printf("  %s\n", err.c_str()); continue; }
            Wait(job);
            ValueType t;
            if (smart.Active() && smart.AliveCount() == 1 && smart.TakeSingle(plain, t)) printf("  type settled: %s\n", ValueTypeName(t));
        } else if (cmd == "undo") {
            if (smart.Active() && smart.CanUndo()) smart.Undo();
            else if (plain.CanUndo()) plain.Undo();
            else { printf("  nothing to undo\n"); continue; }
        } else if (cmd == "new") {
            smart.Reset();
            plain.Reset();
            continue;
        } else if (cmd == "write") {
            const Candidates c = Collect(smart, plain, 1000);
            const size_t row = (size_t)strtoul(a.c_str(), nullptr, 10);
            if (row < 1 || row > c.addr.size()) { printf("  no row %s\n", a.c_str()); continue; }
            std::vector<uint8_t> bytes;
            if (!EncodeValue(b, c.type[row - 1], false, bytes)) { printf("  '%s' isn't a %s\n", b.c_str(), ValueTypeName(c.type[row - 1])); continue; }
            printf("  %s\n", proc.Write(c.addr[row - 1], bytes.data(), bytes.size()) ? "written" : "write failed");
            continue;
        } else if (cmd != "list") {
            printf("  commands: find <v> | next <v> | up | down | changed | same | list | write <row> <v> | undo | new | quit\n");
            continue;
        }

        // list after every scan
        const Candidates c = Collect(smart, plain, 20);
        const uint64_t total = smart.Active() ? smart.Count() : plain.Count();
        printf("  %llu candidate(s)%s\n", (unsigned long long)total, total > c.addr.size() ? " (first 20)" : "");
        for (size_t i = 0; i < c.addr.size(); ++i) {
            std::vector<uint8_t> now(c.size[i]);
            const bool ok = proc.ReadExact(c.addr[i], now.data(), now.size());
            printf("  %2zu  %-28s %-8s %s\n", i + 1, proc.FormatAddress(c.addr[i]).c_str(), ValueTypeName(c.type[i]),
                   ok ? FormatValue(now.data(), now.size(), c.type[i], false).c_str() : "??");
        }
    }
    return 0;
}
