#include "PointerScanner.h"
#include "I18n.h"
#include "Process.h"
#include "RegionMap.h"
#include "Types.h"

#include <algorithm>
#include <cstring>
#include <mutex>
#include <unordered_map>

namespace sieve {

namespace {

struct PtrEntry {
    uint64_t value;   // where it points
    uint64_t addr;    // where it is stored
};

constexpr size_t kMaxMapEntries = 120'000'000;   // ~1.9 GB
constexpr size_t kMaxNodes = 6'000'000;
constexpr int    kMaxVisitsPerAddress = 3;

// Appends every aligned P-sized value in buf[0, got) that points into committed memory.
template <typename P>
void CollectPointers(const uint8_t* buf, size_t got, uint64_t base, const AddressSpaceIndex& valid, std::vector<PtrEntry>& out) {
    for (size_t off = 0; off + sizeof(P) <= got; off += sizeof(P)) {
        P v;
        memcpy(&v, buf + off, sizeof(P));
        if (v < 0x10000 || !valid.Contains(v)) continue;
        out.push_back({ (uint64_t)v, base + off });
    }
}

} // namespace

bool PointerScanner::Run(const Process& proc, const PointerScanConfig& cfg, Job* job, std::string* error) {
    // results_ is only replaced at the very end, so a UI frame that still reads the old list
    // while this starts can't race with it.
    std::vector<AddressExpr> found;
    mapSize_ = 0;
    if (!proc.IsOpen()) { results_.clear(); if (error) *error = T("프로세스가 없습니다."); return false; }
    const int ps = proc.PointerSize();

    // --- 1. pointer map -----------------------------------------------------
    if (job) job->SetStatus(T("포인터 맵 만드는 중..."));
    AddressSpaceIndex valid;
    valid.Build(proc);

    RegionFilter f;
    f.writable = Tri::Yes;
    f.copyOnWrite = Tri::Any;     // untouched .data pages of modules are copy-on-write
    f.typeMapped = cfg.includeMapped;
    std::vector<Region> regions = QueryRegions(proc, f);

    constexpr uint64_t kChunk = 4u << 20;
    struct Piece { uint64_t base, size; };
    std::vector<Piece> pieces;
    for (auto& r : regions)
        for (uint64_t a = r.base; a < r.End(); a += kChunk) pieces.push_back({ a, std::min(kChunk, r.End() - a) });

    const unsigned workers = WorkerCount();
    std::vector<std::vector<PtrEntry>> local(workers);
    std::vector<std::vector<uint8_t>> buffers(workers);
    std::atomic<size_t> done{ 0 }, entries{ 0 };
    std::atomic<bool> overflow{ false };

    ParallelFor(pieces.size(), [&](size_t i, unsigned wid) {
        if ((job && job->Cancelled()) || overflow) return;
        const Piece& pc = pieces[i];
        auto& buf = buffers[wid];
        buf.resize(pc.size);
        const size_t got = proc.Read(pc.base, buf.data(), pc.size);
        auto& out = local[wid];
        const size_t before = out.size();
        if (ps == 8) CollectPointers<uint64_t>(buf.data(), got, pc.base, valid, out);
        else CollectPointers<uint32_t>(buf.data(), got, pc.base, valid, out);
        if (entries.fetch_add(out.size() - before) > kMaxMapEntries) overflow = true;
        if (job) job->SetProgress(0.5f * (float)(done.fetch_add(1) + 1) / (float)pieces.size());
    });

    if (job && job->Cancelled()) { results_.clear(); if (error) *error = T("취소했습니다."); return false; }
    if (overflow) { results_.clear(); if (error) *error = T("포인터가 너무 많아 맵을 만들 수 없습니다. 대상 메모리가 너무 큽니다."); return false; }

    for (auto& b : buffers) std::vector<uint8_t>().swap(b);

    // Sort each worker's entries in parallel, then merge the sorted runs pairwise (also in parallel).
    if (job) job->SetStatus(Tf("포인터 맵 정렬 중... (%s개)", FormatCount(entries.load()).c_str()));
    auto byValue = [](const PtrEntry& a, const PtrEntry& b) { return a.value < b.value; };
    std::vector<std::vector<PtrEntry>> runs;
    for (auto& v : local) if (!v.empty()) runs.push_back(std::move(v));
    ParallelFor(runs.size(), [&](size_t i, unsigned) { std::sort(runs[i].begin(), runs[i].end(), byValue); });
    while (runs.size() > 1) {
        std::vector<std::vector<PtrEntry>> merged((runs.size() + 1) / 2);
        ParallelFor(merged.size(), [&](size_t i, unsigned) {
            if (2 * i + 1 == runs.size()) { merged[i] = std::move(runs[2 * i]); return; }
            auto& a = runs[2 * i];
            auto& b = runs[2 * i + 1];
            merged[i].resize(a.size() + b.size());
            std::merge(a.begin(), a.end(), b.begin(), b.end(), merged[i].begin(), byValue);
            std::vector<PtrEntry>().swap(a);
            std::vector<PtrEntry>().swap(b);
        });
        runs.swap(merged);
    }
    std::vector<PtrEntry> map;
    if (!runs.empty()) map.swap(runs[0]);
    mapSize_ = map.size();

    // --- 2. backward search -------------------------------------------------
    if (job) job->SetStatus(T("경로 찾는 중..."));
    std::vector<ModuleInfo> mods = proc.Modules();
    auto moduleOf = [&](uint64_t a) -> const ModuleInfo* {
        auto it = std::upper_bound(mods.begin(), mods.end(), a, [](uint64_t x, const ModuleInfo& m) { return x < m.base; });
        if (it == mods.begin()) return nullptr;
        --it;
        return it->Contains(a) ? &*it : nullptr;
    };

    struct Node { uint64_t addr; int64_t off; int32_t parent; };
    std::vector<Node> nodes;
    nodes.push_back({ cfg.target, 0, -1 });
    std::vector<int32_t> frontier{ 0 }, next;
    std::unordered_map<uint64_t, uint8_t> visits;
    bool truncated = false;

    if (const ModuleInfo* m = moduleOf(cfg.target)) {   // target is itself static
        AddressExpr e;
        e.module = ToUtf8(m->name);
        e.base = cfg.target - m->base;
        found.push_back(e);
    }

    for (int depth = 1; depth <= cfg.maxDepth && !frontier.empty(); ++depth) {
        next.clear();
        for (size_t fi = 0; fi < frontier.size(); ++fi) {
            if (job && job->Cancelled()) break;
            if (found.size() >= cfg.maxResults) break;
            const int32_t idx = frontier[fi];
            const Node n = nodes[idx];
            const uint64_t lo = n.addr >= cfg.maxOffset ? n.addr - cfg.maxOffset : 0;
            auto it = std::lower_bound(map.begin(), map.end(), lo, [](const PtrEntry& e, uint64_t v) { return e.value < v; });
            for (; it != map.end() && it->value <= n.addr; ++it) {
                const uint64_t a = it->addr;
                const int64_t off = (int64_t)(n.addr - it->value);
                if (const ModuleInfo* m = moduleOf(a)) {
                    AddressExpr e;
                    e.module = ToUtf8(m->name);
                    e.base = a - m->base;
                    e.offsets.push_back(off);
                    for (int32_t k = idx; nodes[k].parent != -1; k = nodes[k].parent) e.offsets.push_back(nodes[k].off);
                    found.push_back(std::move(e));
                    if (found.size() >= cfg.maxResults) break;
                    continue;
                }
                if (depth == cfg.maxDepth) continue;
                if (nodes.size() >= kMaxNodes) { truncated = true; continue; }
                uint8_t& v = visits[a];
                if (v >= kMaxVisitsPerAddress) continue;
                ++v;
                nodes.push_back({ a, off, idx });
                next.push_back((int32_t)nodes.size() - 1);
            }
            if (job) job->SetProgress(0.5f + 0.5f * ((float)(depth - 1) + (float)(fi + 1) / (float)frontier.size()) / (float)cfg.maxDepth);
        }
        frontier.swap(next);
    }

    std::stable_sort(found.begin(), found.end(), [](const AddressExpr& a, const AddressExpr& b) {
        if (a.offsets.size() != b.offsets.size()) return a.offsets.size() < b.offsets.size();
        int64_t sa = 0, sb = 0;
        for (auto o : a.offsets) sa += o < 0 ? -o : o;
        for (auto o : b.offsets) sb += o < 0 ? -o : o;
        return sa < sb;
    });

    const bool full = found.size() >= cfg.maxResults;
    results_.swap(found);
    if (job) {
        std::string s = Tf("%s개 경로 · 포인터 맵 %s개", FormatCount(results_.size()).c_str(), FormatCount(mapSize_).c_str());
        if (truncated) s += T(" · 노드 한도 도달(일부만 탐색)");
        if (full) s += T(" · 결과 한도 도달");
        if (job->Cancelled()) s += T(" · 중간에 취소됨");
        job->SetStatus(s);
    }
    return true;
}

size_t PointerScanner::Rescan(const Process& proc, uint64_t newTarget, Job* job) {
    std::vector<AddressExpr> keep;
    for (size_t i = 0; i < results_.size(); ++i) {
        if (job && job->Cancelled()) return results_.size();
        uint64_t a;
        if (results_[i].Resolve(proc, a) && a == newTarget) keep.push_back(results_[i]);
        if (job && (i & 255) == 0) job->SetProgress((float)i / (float)results_.size());
    }
    results_.swap(keep);
    if (job) job->SetStatus(Tf("재스캔: %s개 경로 남음", FormatCount(results_.size()).c_str()));
    return results_.size();
}

} // namespace sieve
