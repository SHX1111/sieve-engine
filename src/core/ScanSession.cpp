#include "ScanSession.h"
#include "I18n.h"
#include "Process.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstring>
#include <limits>
#include <new>
#include <type_traits>

#if defined(_MSC_VER)
#include <intrin.h>
#endif

namespace sieve {

namespace {

constexpr uint64_t kPage = 4096;

inline bool SpanOk(const std::vector<uint8_t>& bad, uint64_t readBase, uint64_t at, size_t len) {
    return SpanReadable(bad, readBase, at, len);
}

#if defined(_MSC_VER) && !defined(__clang__)
inline unsigned Ctz64(uint64_t v) { unsigned long i; _BitScanForward64(&i, v); return (unsigned)i; }
inline unsigned Pop64(uint64_t v) { return (unsigned)__popcnt64(v); }
#else
inline unsigned Ctz64(uint64_t v) { return (unsigned)__builtin_ctzll(v); }
inline unsigned Pop64(uint64_t v) { return (unsigned)__builtin_popcountll(v); }
#endif

// Clears the bits of slots that touch an unreadable page. Slot k covers [base + k*al, +vs).
void ClearBadSlots(uint64_t* bits, uint32_t slots, uint32_t al, size_t vs, uint64_t base, const std::vector<uint8_t>& bad) {
    if (!slots) return;
    const uint64_t first = base & ~(kPage - 1);
    for (size_t i = 0; i < bad.size(); ++i) {
        if (!bad[i]) continue;
        const int64_t pa = (int64_t)(first + i * kPage) - (int64_t)base;   // page start, relative to base
        const int64_t lo = pa - (int64_t)vs + 1;                           // lowest slot start reaching into it
        const int64_t hi = pa + (int64_t)kPage - 1;                        // highest slot start inside it
        if (hi < 0) continue;
        const uint64_t k0 = lo <= 0 ? 0 : ((uint64_t)lo + al - 1) / al;
        const uint64_t k1 = std::min<uint64_t>(slots - 1, (uint64_t)hi / al);
        for (uint64_t k = k0; k <= k1; ++k) bits[k / 64] &= ~(1ull << (k % 64));
    }
}

inline uint64_t CountBits(const uint64_t* bits, size_t words) {
    uint64_t c = 0;
    for (size_t i = 0; i < words; ++i) c += Pop64(bits[i]);
    return c;
}

// Operand view of a parsed number for type T.
template <typename T>
struct Operand {
    T      a{}, lo{}, hi{};
    double ad = 0, tol = 0;   // floats: Exact accepts |v - ad| <= tol
    Operand(const Number& na, const Number& nb) {
        if constexpr (std::is_floating_point_v<T>) {
            ad = na.f;
            a = (T)na.f;
            lo = (T)std::min(na.f, nb.f);
            hi = (T)std::max(na.f, nb.f);
            // "Rounded" compare, like typing 100.5 - but never tighter than T itself can store.
            tol = std::max(0.5 * std::pow(10.0, -(double)na.decimals), std::fabs(na.f) * (double)std::numeric_limits<T>::epsilon());
        } else {
            a = (T)na.i;
            T b = (T)nb.i;
            lo = std::min(a, b);
            hi = std::max(a, b);
        }
    }
};

// Value-only test (first-scan modes; also valid in next scans). Comparisons are false for NaN,
// so NaN only survives "unknown".
template <ScanMode M, typename T>
inline bool TestValue(const Operand<T>& o, T v) {
    if constexpr (M == ScanMode::Exact) {
        if constexpr (std::is_floating_point_v<T>) return std::fabs((double)v - o.ad) <= o.tol;   // one compare: predictable
        else return v == o.a;
    } else if constexpr (M == ScanMode::Greater) {
        return v > o.a;
    } else if constexpr (M == ScanMode::Less) {
        return v < o.a;
    } else if constexpr (M == ScanMode::Between) {
        return (v >= o.lo) & (v <= o.hi);   // '&': no branch
    } else {
        return true;
    }
}

// Test against the previous value (all next-scan modes).
template <ScanMode M, typename T>
inline bool TestPair(const Operand<T>& o, T cur, T prev) {
    if constexpr (M == ScanMode::Changed) {
        return memcmp(&cur, &prev, sizeof(T)) != 0;
    } else if constexpr (M == ScanMode::Unchanged) {
        return memcmp(&cur, &prev, sizeof(T)) == 0;
    } else if constexpr (M == ScanMode::Increased) {
        return cur > prev;
    } else if constexpr (M == ScanMode::Decreased) {
        return cur < prev;
    } else if constexpr (M == ScanMode::IncreasedBy || M == ScanMode::DecreasedBy) {
        if constexpr (std::is_floating_point_v<T>) {
            const double d = M == ScanMode::IncreasedBy ? (double)cur - (double)prev : (double)prev - (double)cur;
            return std::fabs(d - o.ad) <= o.tol;
        } else {
            using U = std::make_unsigned_t<T>;   // wrap-around difference
            const U d = M == ScanMode::IncreasedBy ? (U)((U)cur - (U)prev) : (U)((U)prev - (U)cur);
            return d == (U)o.a;
        }
    } else {
        return TestValue<M>(o, cur);
    }
}

template <ScanMode M> using ModeC = std::integral_constant<ScanMode, M>;

// Calls f(ModeC<m>) so each mode gets its own loop without a switch inside.
template <typename F>
void DispatchFirstMode(ScanMode m, F&& f) {
    switch (m) {
        case ScanMode::Exact:   f(ModeC<ScanMode::Exact>{}); break;
        case ScanMode::Greater: f(ModeC<ScanMode::Greater>{}); break;
        case ScanMode::Less:    f(ModeC<ScanMode::Less>{}); break;
        case ScanMode::Between: f(ModeC<ScanMode::Between>{}); break;
        default:                f(ModeC<ScanMode::Unknown>{}); break;
    }
}

template <typename F>
void DispatchNextMode(ScanMode m, F&& f) {
    switch (m) {
        case ScanMode::Exact:       f(ModeC<ScanMode::Exact>{}); break;
        case ScanMode::Greater:     f(ModeC<ScanMode::Greater>{}); break;
        case ScanMode::Less:        f(ModeC<ScanMode::Less>{}); break;
        case ScanMode::Between:     f(ModeC<ScanMode::Between>{}); break;
        case ScanMode::Increased:   f(ModeC<ScanMode::Increased>{}); break;
        case ScanMode::Decreased:   f(ModeC<ScanMode::Decreased>{}); break;
        case ScanMode::IncreasedBy: f(ModeC<ScanMode::IncreasedBy>{}); break;
        case ScanMode::DecreasedBy: f(ModeC<ScanMode::DecreasedBy>{}); break;
        case ScanMode::Changed:     f(ModeC<ScanMode::Changed>{}); break;
        default:                    f(ModeC<ScanMode::Unchanged>{}); break;
    }
}

// Calls f(T{}) with the C++ type for a numeric value type.
template <typename F>
void DispatchType(ValueType t, bool uns, F&& f) {
    switch (t) {
        case ValueType::U8:  f(uint8_t{}); break;
        case ValueType::I16: if (uns) f(uint16_t{}); else f(int16_t{}); break;
        case ValueType::I32: if (uns) f(uint32_t{}); else f(int32_t{}); break;
        case ValueType::I64: if (uns) f(uint64_t{}); else f(int64_t{}); break;
        case ValueType::F32: f(float{}); break;
        case ValueType::F64: f(double{}); break;
        default: break;
    }
}

template <typename T>
inline T Load(const uint8_t* p) { T v; memcpy(&v, p, sizeof(T)); return v; }

// One bitmap word for n <= 64 slots. Exact hits are rare, so a predictable branch is cheapest;
// ordered compares hit about half the time, so they are branch-free.
template <ScanMode M, typename T>
inline uint64_t MatchWord(const uint8_t* p, uint32_t n, uint32_t al, const Operand<T>& o) {
    uint64_t word = 0;
    for (uint32_t j = 0; j < n; ++j) {
        const bool hit = TestValue<M>(o, Load<T>(p + (size_t)j * al));
        if constexpr (M == ScanMode::Exact) { if (hit) word |= 1ull << j; }
        else word |= (uint64_t)hit << j;
    }
    return word;
}

// First scan: one bit per slot (slot k at d + k*al).
template <ScanMode M, typename T>
void MatchSlots(const uint8_t* d, uint32_t slots, uint32_t al, const Operand<T>& o, uint64_t* bits) {
    const uint32_t full = slots / 64;
    const size_t stride = (size_t)al * 64;
    for (uint32_t w = 0; w < full; ++w) bits[w] = MatchWord<M>(d + w * stride, 64, al, o);
    if (const uint32_t rest = slots % 64) bits[full] = MatchWord<M>(d + full * stride, rest, al, o);
}

// Next scan, dense block: clear the bit of every candidate that fails.
template <ScanMode M, typename T>
void FilterDense(const uint8_t* cur, const uint8_t* old, uint32_t al, const Operand<T>& o, uint64_t* bits, size_t words) {
    for (size_t w = 0; w < words; ++w) {
        uint64_t word = bits[w], keep = word;
        while (word) {
            const unsigned bit = Ctz64(word);
            word &= word - 1;
            const size_t off = (w * 64 + bit) * (size_t)al;
            keep ^= (uint64_t)!TestPair<M>(o, Load<T>(cur + off), Load<T>(old + off)) << bit;
        }
        bits[w] = keep;
    }
}

// Next scan, sparse block: compact offs/vals in place to the survivors (with their new values).
template <ScanMode M, typename T>
size_t FilterSparse(const uint8_t* buf, uint32_t lo, uint32_t* offs, uint8_t* vals, size_t n, const Operand<T>& o) {
    size_t w = 0;
    for (size_t i = 0; i < n; ++i) {
        const uint32_t off = offs[i];
        const uint8_t* cur = buf + (off - lo);
        const bool ok = TestPair<M>(o, Load<T>(cur), Load<T>(vals + i * sizeof(T)));
        offs[w] = off;
        memcpy(vals + w * sizeof(T), cur, sizeof(T));
        w += ok;
    }
    return w;
}

inline uint8_t LowerAscii(uint8_t c) { return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32) : c; }

// Code point of the well-formed UTF-8 sequence of exactly len (2 or 3) bytes at p, else -1.
inline int32_t DecodeUtf8(const uint8_t* p, unsigned len) {
    if (len == 2) {
        if (p[0] < 0xC2 || p[0] > 0xDF || (p[1] & 0xC0) != 0x80) return -1;
        return ((p[0] & 0x1F) << 6) | (p[1] & 0x3F);
    }
    if ((p[0] & 0xF0) != 0xE0 || (p[1] & 0xC0) != 0x80 || (p[2] & 0xC0) != 0x80) return -1;
    const int32_t c = ((p[0] & 0x0F) << 12) | ((p[1] & 0x3F) << 6) | (p[2] & 0x3F);
    return (c < 0x800 || (c >= 0xD800 && c <= 0xDFFF)) ? -1 : c;
}

void BuildTextKey(const std::vector<uint8_t>& text, bool wide, bool caseSensitive, TextKey& k) {
    k = TextKey();
    if (text.empty()) return;
    if (caseSensitive) { k.first.push_back(text[0]); return; }
    const uint16_t* f = CaseFoldTable();
    auto addFirst = [&](uint8_t b) { if (std::find(k.first.begin(), k.first.end(), b) == k.first.end()) k.first.push_back(b); };
    if (wide) {
        for (size_t i = 0; i + 1 < text.size(); i += 2) k.fold.push_back(f[text[i] | (text[i + 1] << 8)]);
        if (k.fold.empty()) { k.first.push_back(text[0]); return; }
        for (uint32_t c = 0; c < 65536; ++c)   // low byte of every unit in the first unit's case class
            if (f[c] == k.fold[0]) addFirst((uint8_t)c);
        return;
    }
    for (size_t i = 0; i < text.size();) {
        const uint8_t b = text[i];
        const unsigned len = b < 0x80 ? 1 : (b >= 0xC2 && b <= 0xDF) ? 2 : (b & 0xF0) == 0xE0 ? 3 : 0;
        const int32_t c = len == 1 ? b : (len && i + len <= text.size()) ? DecodeUtf8(&text[i], len) : -1;
        if (c < 0) { k.fold.push_back(b); k.lens.push_back(0); ++i; continue; }   // 4-byte or invalid: exact
        k.fold.push_back(len == 1 ? LowerAscii(b) : f[c]);
        k.lens.push_back((uint8_t)len);
        i += len;
    }
    // Lead bytes of every same-length character in the first character's case class.
    switch (k.lens[0]) {
        case 1:  for (uint32_t c = 0; c < 0x80; ++c) if (LowerAscii((uint8_t)c) == k.fold[0]) addFirst((uint8_t)c); break;
        case 2:  for (uint32_t c = 0x80; c < 0x800; ++c) if (f[c] == k.fold[0]) addFirst((uint8_t)(0xC0 | (c >> 6))); break;
        case 3:  for (uint32_t c = 0x800; c < 0x10000; ++c)
                     if ((c < 0xD800 || c > 0xDFFF) && f[c] == k.fold[0]) addFirst((uint8_t)(0xE0 | (c >> 12)));
                 break;
        default: addFirst(text[0]); break;
    }
}

// f = CaseFoldTable(), fetched once by the caller.
bool TextMatch(const uint8_t* mem, const std::vector<uint8_t>& pat, const TextKey& k, bool caseSensitive, bool wide, const uint16_t* f) {
    if (caseSensitive) return memcmp(mem, pat.data(), pat.size()) == 0;
    const uint16_t* kf = k.fold.data();
    const size_t units = k.fold.size();
    if (wide) {   // no "equal as is" shortcut: on mixed-case text that branch is a coin flip
        for (size_t u = 0; u < units; ++u)
            if (f[mem[2 * u] | (mem[2 * u + 1] << 8)] != kf[u]) return false;
        return true;
    }
    if (units == pat.size()) {   // one byte per character (ASCII / exact bytes): the fast path
        for (size_t i = 0; i < units; ++i)
            if (LowerAscii(mem[i]) != kf[i]) return false;
        return true;
    }
    const uint8_t* lens = k.lens.data();
    size_t i = 0;
    for (size_t u = 0; u < units; ++u) {
        const unsigned len = lens[u];
        if (len <= 1) {
            // 1: ASCII, folded; a non-ASCII byte never folds to ASCII. 0: a byte >= 0x80 compared
            // exactly, which LowerAscii leaves alone.
            if (LowerAscii(mem[i]) != kf[u]) return false;
            ++i;
            continue;
        }
        if (memcmp(mem + i, &pat[i], len) != 0) {
            const int32_t c = DecodeUtf8(mem + i, len);
            if (c < 0 || f[c] != k.fold[u]) return false;
        }
        i += len;
    }
    return true;
}

template <typename V>
void Release(V& v) { V().swap(v); }

// Worker scratch grown on a bigger block: handing it to a smaller block (by swap) would keep the
// extra room alive for as long as the block lives, so copy instead.
inline bool Oversized(const std::vector<uint8_t>& buf, size_t n) { return buf.capacity() > n + n / 8 + 4096; }

// Undo copies cost as much as the session again: stay under kUndoLimit and a quarter of free RAM.
uint64_t UndoBudget(uint64_t limit) {
    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    if (!GlobalMemoryStatusEx(&ms)) return limit;
    return std::min<uint64_t>(limit, ms.ullAvailPhys / 4);
}

} // namespace

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------
bool ScanSession::Prepare(const ScanRequest& req, bool first, Operands& ops, std::string* error) const {
    auto fail = [&](const char* msg) { if (error) *error = msg; return false; };

    if (first && !ModeAllowedFirst(req.mode)) return fail(T("이 방식은 첫 스캔에서 쓸 수 없습니다."));
    if (!first && !ModeAllowedNext(req.mode)) return fail(T("이 방식은 다음 스캔에서 쓸 수 없습니다."));
    if (!first && req.type != type_) return fail(T("값 타입은 새 스캔에서만 바꿀 수 있습니다."));
    if (req.alignment != 1 && req.alignment != 2 && req.alignment != 4 && req.alignment != 8)
        return fail(T("정렬 값이 올바르지 않습니다."));

    ops.caseSensitive = req.caseSensitive;

    if (IsString(req.type)) {
        const bool needsText = req.mode == ScanMode::Exact;
        if (first && req.mode != ScanMode::Exact) return fail(T("문자열은 '정확한 값'으로 첫 스캔을 해 주세요."));
        if (!first && req.mode != ScanMode::Exact && req.mode != ScanMode::Changed && req.mode != ScanMode::Unchanged)
            return fail(T("문자열 다음 스캔은 정확한 값 / 변경됨 / 변경 안 됨만 됩니다."));
        if (needsText) {
            if (!EncodeValue(req.a, req.type, false, ops.text)) return fail(T("찾을 문자열을 입력해 주세요."));
            if (ops.text.size() > 256) return fail(T("문자열이 너무 깁니다 (최대 256바이트)."));
            BuildTextKey(ops.text, req.type == ValueType::StrW, ops.caseSensitive, ops.key);
        }
        return true;
    }

    const int n = ModeOperandCount(req.mode);
    if (n >= 1) {
        ops.a = ParseNumber(req.a, req.type, req.hex);
        if (!ops.a.ok) return fail(T("값을 숫자로 읽을 수 없습니다. 타입 범위와 16진 설정을 확인해 주세요."));
    }
    if (n >= 2) {
        ops.b = ParseNumber(req.b, req.type, req.hex);
        if (!ops.b.ok) return fail(T("두 번째 값을 숫자로 읽을 수 없습니다."));
    } else {
        ops.b = ops.a;
    }
    // "> 40000" on a 2-byte value only makes sense unsigned; (int16_t)40000 would be negative.
    const bool ordered = req.mode == ScanMode::Greater || req.mode == ScanMode::Less || req.mode == ScanMode::Between;
    ops.uns = ordered && !IsFloat(req.type) && (ops.a.overSigned || ops.b.overSigned);
    return true;
}

bool ScanSession::StartFirst(const Process& proc, const ScanRequest& req, Job& job, std::string* error) {
    if (!proc.IsOpen()) { if (error) *error = T("먼저 프로세스를 선택해 주세요."); return false; }
    Operands ops;
    if (!Prepare(req, true, ops, error)) return false;
    if (job.Busy()) { if (error) *error = T("다른 작업이 진행 중입니다."); return false; }
    Reset();
    return job.Start([this, &proc, req, ops](Job& j) { RunFirst(proc, req, ops, j); });
}

bool ScanSession::RunFirstNow(const Process& proc, const ScanRequest& req, Job& job, std::string* error) {
    if (!proc.IsOpen()) { if (error) *error = T("먼저 프로세스를 선택해 주세요."); return false; }
    Operands ops;
    if (!Prepare(req, true, ops, error)) return false;
    Reset();
    RunFirst(proc, req, ops, job);
    return true;
}

bool ScanSession::RunNextNow(const Process& proc, const ScanRequest& req, Job& job, std::string* error) {
    if (!proc.IsOpen()) { if (error) *error = T("먼저 프로세스를 선택해 주세요."); return false; }
    if (!Active()) { if (error) *error = T("첫 스캔을 먼저 해 주세요."); return false; }
    Operands ops;
    if (!Prepare(req, false, ops, error)) return false;
    RunNext(proc, req, ops, job);
    return true;
}

bool ScanSession::StartNext(const Process& proc, const ScanRequest& req, Job& job, std::string* error) {
    if (!proc.IsOpen()) { if (error) *error = T("먼저 프로세스를 선택해 주세요."); return false; }
    if (!Active()) { if (error) *error = T("첫 스캔을 먼저 해 주세요."); return false; }
    Operands ops;
    if (!Prepare(req, false, ops, error)) return false;
    if (job.Busy()) { if (error) *error = T("다른 작업이 진행 중입니다."); return false; }
    return job.Start([this, &proc, req, ops](Job& j) { RunNext(proc, req, ops, j); });
}

void ScanSession::Reset() {
    Release(blocks_);
    Release(undoBlocks_);
    hasUndo_ = false;
    Release(listed_);
    total_ = 0;
    scanCount_ = 0;
    lastCancelled_ = false;
}

// ---------------------------------------------------------------------------
// Block helpers
// ---------------------------------------------------------------------------
static uint32_t SlotCount(uint32_t size, uint32_t readSize, size_t vs, uint32_t align) {
    if (readSize < vs || size == 0) return 0;
    const uint32_t lastOff = std::min<uint32_t>(size - 1, (uint32_t)(readSize - vs));
    return lastOff / align + 1;
}

void ScanSession::Compact(Block& b) const {
    if (b.count == 0) {
        Release(b.bits); Release(b.snapshot); Release(b.offs); Release(b.vals);
        b.dense = false;
        return;
    }
    if (!b.dense) {
        // Don't keep the room of a list that just shrank a lot.
        if (b.offs.capacity() > 2 * b.offs.size() + 1024) { b.offs.shrink_to_fit(); b.vals.shrink_to_fit(); }
        return;
    }
    const uint64_t sparseCost = b.count * (4 + valueSize_);
    const uint64_t denseCost = b.readSize + b.bits.size() * 8;
    if (sparseCost >= denseCost) return;
    std::vector<uint32_t> offs((size_t)b.count);
    std::vector<uint8_t> vals((size_t)b.count * valueSize_);
    size_t i = 0;
    for (size_t w = 0; w < b.bits.size(); ++w) {
        uint64_t word = b.bits[w];
        while (word) {
            const uint32_t off = (uint32_t)(w * 64 + Ctz64(word)) * align_;
            word &= word - 1;
            offs[i] = off;
            memcpy(vals.data() + i * valueSize_, b.snapshot.data() + off, valueSize_);
            ++i;
        }
    }
    b.offs.swap(offs);
    b.vals.swap(vals);
    Release(b.bits);
    Release(b.snapshot);
    b.dense = false;
}

// Bitmap of hits in s.bits (b.count already set) -> whichever form is smaller.
void ScanSession::StoreHits(Block& b, Scratch& s, size_t words) const {
    const size_t vs = valueSize_;
    const uint64_t sparseCost = b.count * (4 + vs);
    const uint64_t denseCost = b.readSize + words * 8;
    if (sparseCost > denseCost) {   // e.g. scanning for 0: snapshot + bitmap
        b.dense = true;
        b.bits.assign(s.bits.begin(), s.bits.begin() + words);
        if (Oversized(s.buf, b.readSize)) b.snapshot.assign(s.buf.begin(), s.buf.begin() + b.readSize);
        else b.snapshot.swap(s.buf);
        return;
    }
    b.dense = false;
    b.offs.resize((size_t)b.count);
    b.vals.resize((size_t)b.count * vs);
    const uint8_t* d = s.buf.data();
    size_t i = 0;
    for (size_t w = 0; w < words; ++w) {
        uint64_t word = s.bits[w];
        while (word) {
            const uint32_t off = (uint32_t)(w * 64 + Ctz64(word)) * align_;
            word &= word - 1;
            b.offs[i] = off;
            memcpy(b.vals.data() + i * vs, d + off, vs);
            ++i;
        }
    }
}

// Nothing in the block could be read. If the target exited, keep the block as it was (the result
// stays a valid superset, like a cancel); otherwise its memory was freed: drop its candidates.
void ScanSession::LostBlock(const Process& p, Block& b, Tally& t) const {
    if (!p.IsAlive()) { t.gone = true; return; }
    b.count = 0;
    Compact(b);
}

// ---------------------------------------------------------------------------
// First scan
// ---------------------------------------------------------------------------
template <typename T>
void ScanSession::FirstBlockT(const Process& p, Block& b, const Operands& ops, ScanMode mode, Scratch& s, Tally& t) const {
    constexpr size_t vs = sizeof(T);
    b.count = 0;
    s.buf.resize(b.readSize);
    if (!ReadTolerant(p, b.base, b.readSize, s.buf.data(), s.bad)) { if (!p.IsAlive()) t.gone = true; return; }
    t.bytes += b.readSize;
    const uint32_t slots = SlotCount(b.size, b.readSize, vs, align_);
    if (!slots) return;
    const size_t words = (slots + 63) / 64;
    s.bits.resize(words);
    uint64_t* bits = s.bits.data();
    if (mode == ScanMode::Unknown) {
        std::fill(bits, bits + words, ~0ull);
        if (slots % 64) bits[words - 1] = (1ull << (slots % 64)) - 1;
    } else {
        const Operand<T> o(ops.a, ops.b);
        DispatchFirstMode(mode, [&](auto m) { MatchSlots<decltype(m)::value>(s.buf.data(), slots, align_, o, bits); });
    }
    if (!s.bad.empty()) ClearBadSlots(bits, slots, align_, vs, b.base, s.bad);
    b.count = CountBits(bits, words);
    if (b.count) StoreHits(b, s, words);
}

void ScanSession::FirstBlockText(const Process& p, Block& b, const Operands& ops, Scratch& s, Tally& t) const {
    const size_t n = ops.text.size();
    b.count = 0;
    s.buf.resize(b.readSize);
    if (!ReadTolerant(p, b.base, b.readSize, s.buf.data(), s.bad)) { if (!p.IsAlive()) t.gone = true; return; }
    t.bytes += b.readSize;
    const uint32_t slots = SlotCount(b.size, b.readSize, n, align_);
    if (!slots) return;
    const bool wide = type_ == ValueType::StrW;
    const uint8_t* d = s.buf.data();
    // Jump between bytes a match can start with (every case of the first character).
    const uint8_t* keys = ops.key.first.empty() ? ops.text.data() : ops.key.first.data();
    const size_t nKeys = ops.key.first.empty() ? 1 : ops.key.first.size();
    const uint8_t* end = d + (size_t)(slots - 1) * align_ + 1;
    const uint16_t* fold = ops.caseSensitive ? nullptr : CaseFoldTable();
    for (const uint8_t* p = d; (p = FindAnyByte(p, end, keys, nKeys)) != nullptr; ++p) {
        const uint32_t off = (uint32_t)(p - d);
        if (off % align_) continue;
        if (!TextMatch(p, ops.text, ops.key, ops.caseSensitive, wide, fold)) continue;
        if (!s.bad.empty() && !SpanOk(s.bad, b.base, b.base + off, n)) continue;
        b.offs.push_back(off);
        b.vals.insert(b.vals.end(), p, p + n);
    }
    b.count = b.offs.size();
    b.offs.shrink_to_fit();
    b.vals.shrink_to_fit();
}

void ScanSession::RunFirst(const Process& proc, ScanRequest req, Operands ops, Job& job) {
    const auto t0 = std::chrono::steady_clock::now();
    job.SetStatus(T("메모리 영역 조사 중..."));

    type_ = req.type;
    valueSize_ = IsString(req.type) ? ops.text.size() : ValueTypeSize(req.type);
    align_ = req.alignment;

    // Touching regions are merged so values straddling a region boundary are seen, then cut into
    // blocks. Each block may read a few bytes past its end so values straddling a block boundary are
    // still seen. Block bases are aligned (the filter's start may be any address).
    const std::vector<Region> regions = MergeTouching(QueryRegions(proc, req.filter));
    std::vector<Block> blocks;
    for (const Region& r : regions) {
        const uint64_t start = (r.base + align_ - 1) & ~(uint64_t)(align_ - 1), end = r.End();
        for (uint64_t a = start; a < end; a += kBlockSize) {
            Block b;
            b.base = a;
            b.size = (uint32_t)std::min<uint64_t>(kBlockSize, end - a);
            b.readSize = (uint32_t)std::min<uint64_t>((uint64_t)b.size + valueSize_ - 1, end - a);
            blocks.push_back(std::move(b));
        }
    }

    job.SetStatus(T("스캔 중... (") + FormatCount(TotalSize(regions) >> 20) + " MB)");
    std::atomic<size_t> done{ 0 };
    Tally tally;
    if (blocks.empty() && !proc.IsAlive()) tally.gone = true;
    const size_t total = blocks.size();
    bool noMemory = false;
    try {
        std::vector<Scratch> scratch(WorkerCount());
        ParallelFor(total, [&](size_t i, unsigned wid) {
            if (job.Cancelled() || tally.gone) return;
            Block& b = blocks[i];
            Scratch& s = scratch[wid];
            if (IsString(type_)) FirstBlockText(proc, b, ops, s, tally);
            else DispatchType(type_, ops.uns, [&](auto v) { FirstBlockT<decltype(v)>(proc, b, ops, req.mode, s, tally); });
            job.SetProgress((float)(done.fetch_add(1) + 1) / (float)total);
        });
    } catch (const std::bad_alloc&) {
        noMemory = true;
    }

    if (job.Cancelled() || tally.gone || noMemory) {
        Release(blocks);
        Reset();
        lastCancelled_ = true;
        job.SetStatus(noMemory ? T("메모리가 부족해 스캔을 멈췄습니다.")
                      : tally.gone ? T("대상 프로그램이 종료되어 스캔을 멈췄습니다.") : T("스캔을 취소했습니다."));
        return;
    }

    blocks.erase(std::remove_if(blocks.begin(), blocks.end(), [](const Block& b) { return b.count == 0; }), blocks.end());
    blocks.shrink_to_fit();
    blocks_.swap(blocks);
    scanCount_ = 1;
    lastCancelled_ = false;
    Finish(job, std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count(), TotalSize(regions));
}

// ---------------------------------------------------------------------------
// Next scan
// ---------------------------------------------------------------------------
template <typename T>
void ScanSession::NextBlockT(const Process& p, Block& b, const Operands& ops, ScanMode mode, Scratch& s, Tally& t) const {
    constexpr size_t vs = sizeof(T);
    if (b.count == 0) return;
    const Operand<T> o(ops.a, ops.b);

    if (b.dense) {
        s.buf.resize(b.readSize);
        if (!ReadTolerant(p, b.base, b.readSize, s.buf.data(), s.bad)) { LostBlock(p, b, t); return; }
        t.bytes += b.readSize;
        DispatchNextMode(mode, [&](auto m) {
            FilterDense<decltype(m)::value>(s.buf.data(), b.snapshot.data(), align_, o, b.bits.data(), b.bits.size());
        });
        if (!s.bad.empty()) ClearBadSlots(b.bits.data(), SlotCount(b.size, b.readSize, vs, align_), align_, vs, b.base, s.bad);
        b.count = CountBits(b.bits.data(), b.bits.size());
        if (b.count) {   // the new values become the snapshot
            if (Oversized(s.buf, b.readSize) && b.snapshot.size() == b.readSize) memcpy(b.snapshot.data(), s.buf.data(), b.readSize);
            else b.snapshot.swap(s.buf);
        }
        Compact(b);
        return;
    }

    // Sparse: read only the span that still holds candidates.
    const uint32_t lo = b.offs.front();
    const uint32_t hi = b.offs.back() + (uint32_t)vs;
    s.buf.resize(hi - lo);
    if (!ReadTolerant(p, b.base + lo, hi - lo, s.buf.data(), s.bad)) { LostBlock(p, b, t); return; }
    t.bytes += hi - lo;
    size_t w = 0;
    DispatchNextMode(mode, [&](auto m) {
        w = FilterSparse<decltype(m)::value, T>(s.buf.data(), lo, b.offs.data(), b.vals.data(), b.offs.size(), o);
    });
    if (!s.bad.empty()) {   // drop survivors that touch an unreadable page
        size_t k = 0;
        for (size_t i = 0; i < w; ++i) {
            if (!SpanOk(s.bad, b.base + lo, b.base + b.offs[i], vs)) continue;
            b.offs[k] = b.offs[i];
            memmove(b.vals.data() + k * vs, b.vals.data() + i * vs, vs);
            ++k;
        }
        w = k;
    }
    b.offs.resize(w);
    b.vals.resize(w * vs);
    b.count = w;
    Compact(b);
}

void ScanSession::NextBlockText(const Process& p, Block& b, const Operands& ops, ScanMode mode, Scratch& s, Tally& t) const {
    if (b.count == 0) return;
    const size_t vs = valueSize_;
    const size_t span = std::max(vs, ops.text.size());
    const uint32_t lo = b.offs.front();
    const uint32_t hi = b.offs.back() + (uint32_t)span;
    s.buf.resize(hi - lo);
    if (!ReadTolerant(p, b.base + lo, hi - lo, s.buf.data(), s.bad)) { LostBlock(p, b, t); return; }
    t.bytes += hi - lo;
    const bool wide = type_ == ValueType::StrW;
    const uint16_t* fold = ops.caseSensitive ? nullptr : CaseFoldTable();
    size_t w = 0;
    for (size_t i = 0; i < b.offs.size(); ++i) {
        const uint32_t off = b.offs[i];
        const uint8_t* cur = s.buf.data() + (off - lo);
        bool ok;
        switch (mode) {
            case ScanMode::Changed:   ok = memcmp(cur, b.vals.data() + i * vs, vs) != 0; break;
            case ScanMode::Unchanged: ok = memcmp(cur, b.vals.data() + i * vs, vs) == 0; break;
            default:                  ok = TextMatch(cur, ops.text, ops.key, ops.caseSensitive, wide, fold); break;
        }
        if (ok && !s.bad.empty()) ok = SpanOk(s.bad, b.base + lo, b.base + off, span);
        if (!ok) continue;
        b.offs[w] = off;
        memcpy(b.vals.data() + w * vs, cur, vs);
        ++w;
    }
    b.offs.resize(w);
    b.vals.resize(w * vs);
    b.count = w;
    Compact(b);
}

void ScanSession::RunNext(const Process& proc, ScanRequest req, Operands ops, Job& job) {
    const auto t0 = std::chrono::steady_clock::now();
    job.SetStatus(T("다음 스캔 중..."));

    // Keep a copy for "undo" when it is affordable. Each worker copies the block it is about to
    // change; blocks a cancel skips are copied too, so the undo copy is always complete.
    Release(undoBlocks_);
    hasUndo_ = false;
    bool keepUndo = MemoryBytes() <= UndoBudget(kUndoLimit);
    std::atomic<bool> undoFailed{ false };
    std::atomic<size_t> done{ 0 };
    Tally tally;
    const size_t total = blocks_.size();
    bool noMemory = false;

    // Cancelling leaves unprocessed blocks untouched: the result is still a valid superset.
    try {
        if (keepUndo) undoBlocks_.resize(total);
        std::vector<Scratch> scratch(WorkerCount());
        ParallelFor(total, [&](size_t i, unsigned wid) {
            Block& b = blocks_[i];
            if (keepUndo && !undoFailed) {
                try { undoBlocks_[i] = b; } catch (const std::bad_alloc&) { undoFailed = true; }
            }
            if (job.Cancelled() || tally.gone) return;
            Scratch& s = scratch[wid];
            if (IsString(type_)) NextBlockText(proc, b, ops, req.mode, s, tally);
            else DispatchType(type_, ops.uns, [&](auto v) { NextBlockT<decltype(v)>(proc, b, ops, req.mode, s, tally); });
            job.SetProgress((float)(done.fetch_add(1) + 1) / (float)total);
        });
    } catch (const std::bad_alloc&) {
        noMemory = true;   // every block is still consistent: finish like a cancel
    }
    if (noMemory || undoFailed) keepUndo = false;
    if (keepUndo) hasUndo_ = true;
    else Release(undoBlocks_);

    lastCancelled_ = job.Cancelled() || tally.gone || noMemory;
    blocks_.erase(std::remove_if(blocks_.begin(), blocks_.end(), [](const Block& b) { return b.count == 0; }), blocks_.end());
    ++scanCount_;
    const char* note = noMemory ? T(" · 메모리 부족으로 중단됨") : tally.gone ? T(" · 대상 프로그램이 종료됨") : nullptr;
    Finish(job, std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count(), tally.bytes.load(), note);
}

// ---------------------------------------------------------------------------
void ScanSession::Finish(Job& job, double ms, uint64_t bytes, const char* note) {
    lastMs_ = ms;
    lastBytes_ = bytes;
    Rebuild();
    std::string s = Tf("%s개 찾음 · %d ms", FormatCount(total_).c_str(), (int)ms);
    if (bytes >= (1u << 20) && ms > 0.5) s += Tf(" · %s MB/s", FormatCount((uint64_t)(bytes / 1048576.0 / (ms / 1000.0))).c_str());
    if (note) s += note;
    else if (lastCancelled_) s += T(" · 중간에 취소됨");
    job.SetStatus(s);
}

void ScanSession::Rebuild() {
    total_ = 0;
    for (auto& b : blocks_) total_ += b.count;
    const size_t want = (size_t)std::min<uint64_t>(total_, kMaxListed);
    if (listed_.capacity() > 2 * want + 4096) Release(listed_);   // don't keep 8 MB of rows for a few hits
    listed_.clear();
    listed_.reserve(want);
    for (uint32_t bi = 0; bi < blocks_.size() && listed_.size() < kMaxListed; ++bi) {
        const Block& b = blocks_[bi];
        if (b.dense) {
            for (size_t w = 0; w < b.bits.size() && listed_.size() < kMaxListed; ++w) {
                uint64_t word = b.bits[w];
                while (word && listed_.size() < kMaxListed) {
                    const uint32_t k = (uint32_t)(w * 64 + Ctz64(word));
                    word &= word - 1;
                    listed_.push_back({ bi, k * align_ });
                }
            }
        } else {
            for (uint32_t off : b.offs) {
                if (listed_.size() >= kMaxListed) break;
                listed_.push_back({ bi, off });
            }
        }
    }
}

void ScanSession::Undo() {
    if (!hasUndo_) return;
    blocks_.swap(undoBlocks_);
    Release(undoBlocks_);
    hasUndo_ = false;
    if (scanCount_ > 1) --scanCount_;
    lastCancelled_ = false;
    Rebuild();
}

bool ScanSession::PreviousValue(const ResultRef& r, uint8_t* out) const {
    if (r.block >= blocks_.size()) return false;
    const Block& b = blocks_[r.block];
    if (b.dense) {
        if (r.offset + valueSize_ > b.snapshot.size()) return false;
        memcpy(out, b.snapshot.data() + r.offset, valueSize_);
        return true;
    }
    auto it = std::lower_bound(b.offs.begin(), b.offs.end(), r.offset);
    if (it == b.offs.end() || *it != r.offset) return false;
    memcpy(out, b.vals.data() + (size_t)(it - b.offs.begin()) * valueSize_, valueSize_);
    return true;
}

uint64_t ScanSession::MemoryBytes() const {
    uint64_t t = 0;
    for (auto& b : blocks_)
        t += b.bits.capacity() * 8 + b.snapshot.capacity() + b.offs.capacity() * 4 + b.vals.capacity();
    return t + listed_.capacity() * sizeof(ResultRef);
}

} // namespace sieve
