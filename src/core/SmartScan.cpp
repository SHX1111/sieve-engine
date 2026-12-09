// SmartScan.cpp : several value types searched together; the game's changes pick the real one.
#include "SmartScan.h"
#include "I18n.h"
#include "Process.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <chrono>
#include <cmath>
#include <cstdlib>

namespace sieve {

// -------------------------------------------------------------------------------------------------
std::vector<ValueType> SmartTypesFor(const std::string& text, bool wide, std::string* normalized) {
    std::string s = Trim(text);
    if (normalized) *normalized = s;
    if (s.empty()) return {};

    // Thousands separators as games print them: "1,500" / "12,345,678" / "1,500.25"
    // (but "1,5" is a decimal comma).
    auto isThousands = [](const std::string& v) {
        size_t i = (v[0] == '-' || v[0] == '+') ? 1 : 0;
        size_t lead = 0;
        while (i < v.size() && std::isdigit((unsigned char)v[i])) { ++i; ++lead; }
        if (lead == 0 || lead > 3 || i == v.size()) return false;
        bool group = false;
        while (i < v.size() && v[i] == ',') {
            if (v.size() - i < 4) return false;
            for (size_t k = 1; k <= 3; ++k) if (!std::isdigit((unsigned char)v[i + k])) return false;
            i += 4;
            group = true;
        }
        if (!group) return false;
        if (i == v.size()) return true;
        if (v[i] != '.' || i + 1 == v.size()) return false;   // optional ".25" tail
        for (++i; i < v.size(); ++i) if (!std::isdigit((unsigned char)v[i])) return false;
        return true;
    };
    if (isThousands(s)) {
        std::string t;
        for (char c : s) if (c != ',') t += c;
        s = t;
    }

    // Numeric?
    bool numeric = true, decimal = false;
    size_t digits = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (std::isdigit((unsigned char)c)) { ++digits; continue; }
        if ((c == '-' || c == '+') && i == 0) continue;
        if ((c == '.' || c == ',') && !decimal) { decimal = true; continue; }
        numeric = false;
        break;
    }
    if (digits == 0) numeric = false;

    if (!numeric) {
        if (normalized) *normalized = Trim(text);
        return { ValueType::StrA, ValueType::StrW };
    }
    if (decimal) {
        for (auto& c : s) if (c == ',') c = '.';
        if (normalized) *normalized = s;
        return { ValueType::F32, ValueType::F64 };
    }

    if (normalized) *normalized = s;
    errno = 0;
    const long long v = std::strtoll(s.c_str(), nullptr, 10);
    if (errno == ERANGE) return { ValueType::F64 };

    std::vector<ValueType> out;
    if (v >= INT32_MIN && v <= (long long)UINT32_MAX) out.push_back(ValueType::I32);
    else out.push_back(ValueType::I64);
    if (v >= -(1LL << 24) && v <= (1LL << 24)) out.push_back(ValueType::F32);   // floats hold integers exactly up to 2^24
    out.push_back(ValueType::F64);
    if (wide) {
        if (v >= -32768 && v <= 65535) out.push_back(ValueType::I16);
        if (v >= -128 && v <= 255) out.push_back(ValueType::U8);
    }
    return out;
}

// -------------------------------------------------------------------------------------------------
ScanRequest SmartScan::LaneRequest(const ScanRequest& base, ValueType t) {
    ScanRequest r = base;
    r.type = t;
    r.hex = false;
    r.alignment = DefaultAlignment(t);
    return r;
}

bool SmartScan::StartFirst(const Process& proc, const ScanRequest& base, const std::vector<ValueType>& types, Job& job, std::string* error) {
    if (!proc.IsOpen()) { if (error) *error = T("먼저 프로세스를 선택해 주세요."); return false; }
    if (job.Busy()) { if (error) *error = T("다른 작업이 진행 중입니다."); return false; }
    std::vector<ValueType> ok;
    std::string firstErr;
    for (ValueType t : types) {
        ScanSession probe;
        std::string e;
        if (probe.Validate(LaneRequest(base, t), true, &e)) ok.push_back(t);
        else if (firstErr.empty()) firstErr = e;
    }
    if (ok.empty()) { if (error) *error = firstErr.empty() ? T("찾을 값을 넣어 주세요.") : firstErr; return false; }

    Reset();
    for (ValueType t : ok) {
        Lane l;
        l.type = t;
        l.session = std::make_unique<ScanSession>();
        lanes_.push_back(std::move(l));
    }
    return job.Start([this, &proc, base](Job& j) {
        const auto t0 = std::chrono::steady_clock::now();
        const size_t n = lanes_.size();
        uint64_t bytes = 0;
        for (size_t i = 0; i < n && !j.Cancelled(); ++i) {
            Lane& l = lanes_[i];
            j.SetProgressRange((float)i / (float)n, 1.0f / (float)n);
            j.SetStatusPrefix(Tf("%s (%d/%d)", ValueTypeName(l.type), (int)i + 1, (int)n));
            std::string e;
            l.session->RunFirstNow(proc, LaneRequest(base, l.type), j, &e);
            l.scannedLast = true;
            l.aliveBefore = true;
            l.alive = l.session->Active() && l.session->Count() > 0;
            bytes += l.session->LastBytes();
        }
        cancelled_ = j.Cancelled();
        j.SetStatusPrefix("");
        if (cancelled_) {
            for (auto& l : lanes_) l.session->Reset();
            lanes_.clear();
            j.SetStatus(T("스캔을 취소했습니다."));
            return;
        }
        steps_ = 1;
        const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        std::string s = Tf("%s개 찾음 · %d ms", FormatCount(Count()).c_str(), (int)ms);
        if (bytes >= (1u << 20) && ms > 0.5) s += Tf(" · %s MB/s", FormatCount((uint64_t)(bytes / 1048576.0 / (ms / 1000.0))).c_str());
        j.SetStatus(s);
    });
}

bool SmartScan::StartNext(const Process& proc, const ScanRequest& base, Job& job, std::string* error) {
    if (!proc.IsOpen()) { if (error) *error = T("먼저 프로세스를 선택해 주세요."); return false; }
    if (!Active()) { if (error) *error = T("첫 스캔을 먼저 해 주세요."); return false; }
    if (job.Busy()) { if (error) *error = T("다른 작업이 진행 중입니다."); return false; }

    // Decide which lanes take part; a request a lane can't parse rules that lane out.
    std::vector<int> run;
    std::string firstErr;
    for (size_t i = 0; i < lanes_.size(); ++i) {
        Lane& l = lanes_[i];
        if (!l.alive) continue;
        std::string e;
        if (l.session->Validate(LaneRequest(base, l.type), false, &e)) run.push_back((int)i);
        else if (firstErr.empty()) firstErr = e;
    }
    if (run.empty()) { if (error) *error = firstErr.empty() ? T("남은 후보가 없어요.") : firstErr; return false; }

    for (auto& l : lanes_) { l.aliveBefore = l.alive; l.scannedLast = false; }
    undoable_ = true;
    for (size_t i = 0; i < lanes_.size(); ++i)
        if (lanes_[i].alive && std::find(run.begin(), run.end(), (int)i) == run.end()) lanes_[i].alive = false;

    return job.Start([this, &proc, base, run](Job& j) {
        const auto t0 = std::chrono::steady_clock::now();
        const size_t n = run.size();
        uint64_t bytes = 0;
        bool cut = false;
        for (size_t k = 0; k < n && !j.Cancelled() && !cut; ++k) {
            Lane& l = lanes_[run[k]];
            j.SetProgressRange((float)k / (float)n, 1.0f / (float)n);
            j.SetStatusPrefix(Tf("%s (%d/%d)", ValueTypeName(l.type), (int)k + 1, (int)n));
            std::string e;
            if (!l.session->RunNextNow(proc, LaneRequest(base, l.type), j, &e)) continue;   // lane untouched
            l.scannedLast = true;
            l.alive = l.session->Count() > 0;
            bytes += l.session->LastBytes();
            cut = l.session->LastCancelled();   // cancelled, target exited or out of memory: stop here
        }
        cancelled_ = j.Cancelled() || cut;
        j.SetStatusPrefix("");
        ++steps_;
        const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        std::string s = Tf("%s개 찾음 · %d ms", FormatCount(Count()).c_str(), (int)ms);
        if (bytes >= (1u << 20) && ms > 0.5) s += Tf(" · %s MB/s", FormatCount((uint64_t)(bytes / 1048576.0 / (ms / 1000.0))).c_str());
        if (cancelled_) s += T(" · 중간에 취소됨");
        j.SetStatus(s);
    });
}

void SmartScan::Reset() {
    lanes_.clear();
    cancelled_ = false;
    steps_ = 0;
    undoable_ = false;
}

bool SmartScan::Active() const {
    for (auto& l : lanes_) if (l.session && l.session->Active()) return true;
    return false;
}

uint64_t SmartScan::Count() const {
    uint64_t n = 0;
    for (auto& l : lanes_) if (l.alive && l.session) n += l.session->Count();
    return n;
}

int SmartScan::AliveCount() const {
    int n = 0;
    for (auto& l : lanes_) n += l.alive ? 1 : 0;
    return n;
}

bool SmartScan::AllText() const {
    bool any = false;
    for (auto& l : lanes_) {
        if (!l.alive) continue;
        any = true;
        if (!IsString(l.type)) return false;
    }
    return any;
}

bool SmartScan::CanUndo() const {
    if (steps_ < 2 || !undoable_) return false;   // one level, like ScanSession
    for (auto& l : lanes_) if (l.scannedLast && !l.session->CanUndo()) return false;
    return true;
}

void SmartScan::Undo() {
    if (!CanUndo()) return;
    for (auto& l : lanes_) {
        if (l.scannedLast) l.session->Undo();
        l.alive = l.aliveBefore;
        l.scannedLast = false;
    }
    --steps_;
    undoable_ = false;
}

bool SmartScan::TakeSingle(ScanSession& out, ValueType& type) {
    if (AliveCount() != 1) return false;
    for (auto& l : lanes_) {
        if (!l.alive) continue;
        out = std::move(*l.session);
        type = l.type;
        break;
    }
    Reset();
    return true;
}

} // namespace sieve
