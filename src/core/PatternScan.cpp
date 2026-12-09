#include "PatternScan.h"
#include "I18n.h"
#include "Process.h"
#include "Types.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <mutex>

namespace sieve {

static int HexDigit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::optional<Pattern> Pattern::Parse(const std::string& text, std::string* error) {
    auto fail = [&](const std::string& m) -> std::optional<Pattern> { if (error) *error = m; return std::nullopt; };

    // Tokenise: whitespace-separated tokens; a long token without spaces is split every 2 chars.
    std::vector<std::string> tokens;
    std::string cur;
    auto flush = [&] {
        if (cur.empty()) return;
        if (cur.size() > 2 && cur != "??") {
            for (size_t i = 0; i < cur.size(); i += 2) tokens.push_back(cur.substr(i, 2));
        } else {
            tokens.push_back(cur);
        }
        cur.clear();
    };
    for (char c : text) {
        if (std::isspace((unsigned char)c) || c == ',') flush();
        else cur.push_back(c);
    }
    flush();
    if (tokens.empty()) return fail(T("패턴을 입력해 주세요."));

    Pattern p;
    for (auto& t : tokens) {
        if (t == "?" || t == "??" || t == "*" || t == "**") { p.bytes.push_back(0); p.mask.push_back(0); continue; }
        if (t.size() != 2 || HexDigit(t[0]) < 0 || HexDigit(t[1]) < 0) return fail(T("읽을 수 없는 토큰: ") + t);
        p.bytes.push_back((uint8_t)(HexDigit(t[0]) * 16 + HexDigit(t[1])));
        p.mask.push_back(1);
    }
    auto it = std::find(p.mask.begin(), p.mask.end(), (uint8_t)1);
    if (it == p.mask.end()) return fail(T("와일드카드만으로는 검색할 수 없습니다."));
    p.anchor = (size_t)(it - p.mask.begin());
    if (p.bytes.size() > 512) return fail(T("패턴이 너무 깁니다 (최대 512바이트)."));
    return p;
}

std::string Pattern::ToString() const {
    std::string s;
    for (size_t i = 0; i < bytes.size(); ++i) {
        if (i) s.push_back(' ');
        s += mask[i] ? HexBytes(&bytes[i], 1) : "??";
    }
    return s;
}

std::vector<uint64_t> FindPattern(const Process& proc, const Pattern& pat, const RegionFilter& filter,
                                  size_t maxResults, Job* job) {
    // A pattern may cross a region boundary: touching regions are searched as one range.
    return FindPatternIn(proc, pat, MergeTouching(QueryRegions(proc, filter)), maxResults, job);
}

std::vector<uint64_t> FindPatternIn(const Process& proc, const Pattern& pat, const std::vector<Region>& ranges,
                                    size_t maxResults, Job* job) {
    constexpr uint64_t kChunk = 4u << 20;
    struct Piece { uint64_t base; uint64_t size; uint64_t readSize; };

    std::vector<Piece> pieces;
    for (const Region& r : ranges) {
        for (uint64_t a = r.base; a < r.End(); a += kChunk) {
            Piece pc{ a, std::min(kChunk, r.End() - a), 0 };
            pc.readSize = std::min(pc.size + pat.Size() - 1, r.End() - a);   // overlap so matches across chunks are found
            pieces.push_back(pc);
        }
    }

    std::mutex m;
    std::vector<uint64_t> found;
    std::atomic<size_t> done{ 0 };
    std::atomic<bool> full{ false };
    std::vector<std::vector<uint8_t>> buffers(WorkerCount()), bads(WorkerCount());
    const uint8_t key = pat.bytes[pat.anchor];
    const size_t n = pat.Size();

    ParallelFor(pieces.size(), [&](size_t i, unsigned wid) {
        if ((job && job->Cancelled()) || full) return;
        const Piece& pc = pieces[i];
        auto& buf = buffers[wid];
        auto& bad = bads[wid];
        buf.resize(pc.readSize);
        // Pages that can't be read are skipped, not the whole piece; they read as zeros, so a
        // match must not touch one.
        if (pc.readSize >= n && ReadTolerant(proc, pc.base, pc.readSize, buf.data(), bad)) {
            std::vector<uint64_t> local;
            const uint8_t* d = buf.data();
            // Candidate starts s satisfy: s < pc.size and s + n <= readSize.
            const size_t lastStart = std::min<size_t>(pc.size - 1, pc.readSize - n);
            const uint8_t* p = d + pat.anchor;
            const uint8_t* end = d + lastStart + pat.anchor + 1;
            while (p < end) {
                p = FindByte(p, end, key, key);
                if (!p) break;
                const uint8_t* s = p - pat.anchor;
                bool ok = true;
                for (size_t k = 0; k < n; ++k)
                    if (pat.mask[k] && s[k] != pat.bytes[k]) { ok = false; break; }
                const uint64_t at = pc.base + (uint64_t)(s - d);
                if (ok && SpanReadable(bad, pc.base, at, n)) local.push_back(at);
                ++p;
            }
            if (!local.empty()) {
                std::lock_guard<std::mutex> lk(m);
                found.insert(found.end(), local.begin(), local.end());
                if (found.size() >= maxResults) full = true;
            }
        }
        if (job) job->SetProgress((float)(done.fetch_add(1) + 1) / (float)pieces.size());
    });

    std::sort(found.begin(), found.end());
    if (found.size() > maxResults) found.resize(maxResults);
    return found;
}

} // namespace sieve
