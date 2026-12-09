#include "Types.h"
#include "I18n.h"

#include <windows.h>
#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#if defined(__SSE2__) || defined(_M_X64)
#include <emmintrin.h>
#endif

namespace sieve {

// ---------------------------------------------------------------------------
static const char* kTypeNames[] = {
    "1바이트", "2바이트", "4바이트", "8바이트", "Float", "Double", "문자열 (UTF-8)", "문자열 (UTF-16)"
};
static const char* kTypeTags[] = { "u8", "i16", "i32", "i64", "f32", "f64", "str", "wstr" };

const char* ValueTypeName(ValueType t) { return T(kTypeNames[(int)t]); }
const char* ValueTypeTag(ValueType t)  { return kTypeTags[(int)t]; }

bool ValueTypeFromTag(const std::string& tag, ValueType& out) {
    for (int i = 0; i < (int)ValueType::Count; ++i)
        if (tag == kTypeTags[i]) { out = (ValueType)i; return true; }
    return false;
}

size_t ValueTypeSize(ValueType t) {
    switch (t) {
        case ValueType::U8:  return 1;
        case ValueType::I16: return 2;
        case ValueType::I32: return 4;
        case ValueType::I64: return 8;
        case ValueType::F32: return 4;
        case ValueType::F64: return 8;
        default:             return 0;
    }
}

uint32_t DefaultAlignment(ValueType t) {
    switch (t) {
        case ValueType::U8:   return 1;
        case ValueType::I16:  return 2;
        case ValueType::StrA: return 1;
        case ValueType::StrW: return 2;
        default:              return 4;   // 4/8 byte values: 4-aligned "fast scan"
    }
}

// ---------------------------------------------------------------------------
static const char* kModeNames[] = {
    "정확한 값", "보다 큼", "보다 작음", "사이 값", "모르는 초기값",
    "증가함", "감소함", "N만큼 증가", "N만큼 감소", "변경됨", "변경 안 됨"
};

const char* ScanModeName(ScanMode m) { return T(kModeNames[(int)m]); }

bool ModeAllowedFirst(ScanMode m) {
    return m == ScanMode::Exact || m == ScanMode::Greater || m == ScanMode::Less ||
           m == ScanMode::Between || m == ScanMode::Unknown;
}
bool ModeAllowedNext(ScanMode m) { return m != ScanMode::Unknown; }

int ModeOperandCount(ScanMode m) {
    switch (m) {
        case ScanMode::Exact: case ScanMode::Greater: case ScanMode::Less:
        case ScanMode::IncreasedBy: case ScanMode::DecreasedBy:
            return 1;
        case ScanMode::Between:
            return 2;
        default:
            return 0;
    }
}

// ---------------------------------------------------------------------------
std::string Trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && std::isspace((unsigned char)s[a])) ++a;
    while (b > a && std::isspace((unsigned char)s[b - 1])) --b;
    return s.substr(a, b - a);
}

std::string ToLowerAscii(std::string s) {
    for (auto& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

bool ParseHexU64(const std::string& in, uint64_t& out) {
    std::string s = Trim(in);
    if (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s = s.substr(2);
    if (s.empty() || s.size() > 16) return false;
    uint64_t v = 0;
    for (char c : s) {
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return false;
        v = (v << 4) | (uint64_t)d;
    }
    out = v;
    return true;
}

std::string Hex(uint64_t v, int minDigits) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%0*llX", minDigits, (unsigned long long)v);
    return buf;
}

std::string HexBytes(const uint8_t* p, size_t n) {
    static const char* d = "0123456789ABCDEF";
    std::string s;
    s.reserve(n * 3);
    for (size_t i = 0; i < n; ++i) {
        if (i) s.push_back(' ');
        s.push_back(d[p[i] >> 4]);
        s.push_back(d[p[i] & 15]);
    }
    return s;
}

std::string FormatCount(uint64_t n) {
    std::string raw = std::to_string(n), out;
    int c = 0;
    for (int i = (int)raw.size() - 1; i >= 0; --i) {
        out.insert(out.begin(), raw[i]);
        if (++c % 3 == 0 && i > 0) out.insert(out.begin(), ',');
    }
    return out;
}

const uint8_t* FindByte(const uint8_t* p, const uint8_t* end, uint8_t a, uint8_t b) {
#if defined(__SSE2__) || defined(_M_X64)
    const __m128i ka = _mm_set1_epi8((char)a), kb = _mm_set1_epi8((char)b);
    for (; end - p >= 16; p += 16) {
        const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
        const unsigned m = (unsigned)_mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(v, ka), _mm_cmpeq_epi8(v, kb)));
        if (m) {
#if defined(_MSC_VER) && !defined(__clang__)
            unsigned long i;
            _BitScanForward(&i, m);
            return p + i;
#else
            return p + __builtin_ctz(m);
#endif
        }
    }
#endif
    for (; p < end; ++p)
        if (*p == a || *p == b) return p;
    return nullptr;
}

const uint8_t* FindAnyByte(const uint8_t* p, const uint8_t* end, const uint8_t* keys, size_t n) {
    if (n == 0) return nullptr;
    if (n <= 2) return FindByte(p, end, keys[0], keys[n - 1]);
#if defined(__SSE2__) || defined(_M_X64)
    if (n <= 4) {
        const __m128i k0 = _mm_set1_epi8((char)keys[0]), k1 = _mm_set1_epi8((char)keys[1]),
                      k2 = _mm_set1_epi8((char)keys[2]), k3 = _mm_set1_epi8((char)keys[n - 1]);
        for (; end - p >= 16; p += 16) {
            const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
            const __m128i e = _mm_or_si128(_mm_or_si128(_mm_cmpeq_epi8(v, k0), _mm_cmpeq_epi8(v, k1)),
                                           _mm_or_si128(_mm_cmpeq_epi8(v, k2), _mm_cmpeq_epi8(v, k3)));
            const unsigned m = (unsigned)_mm_movemask_epi8(e);
            if (m) {
#if defined(_MSC_VER) && !defined(__clang__)
                unsigned long i;
                _BitScanForward(&i, m);
                return p + i;
#else
                return p + __builtin_ctz(m);
#endif
            }
        }
    }
#endif
    for (; p < end; ++p)
        for (size_t i = 0; i < n; ++i)
            if (*p == keys[i]) return p;
    return nullptr;
}

namespace {

struct FoldTable {
    uint16_t t[65536];
    FoldTable() {
        for (uint32_t c = 0; c < 65536; ++c) t[c] = (uint16_t)c;
        for (uint32_t c = 'A'; c <= 'Z'; ++c) t[c] = (uint16_t)(c + 32);   // if the API below fails
        // fold(c) = lower(upper(c)), locale-independent; surrogates are left alone.
        auto map = [&](uint32_t lo, uint32_t hi) {
            const int n = (int)(hi - lo);
            std::vector<wchar_t> src((size_t)n), up((size_t)n), low((size_t)n);
            for (int i = 0; i < n; ++i) src[i] = (wchar_t)(lo + i);
            if (LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, src.data(), n, up.data(), n, nullptr, nullptr, 0) != n) return;
            if (LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, up.data(), n, low.data(), n, nullptr, nullptr, 0) != n) return;
            for (int i = 0; i < n; ++i) {
                const uint16_t f = (uint16_t)low[i];
                if (f < 0xD800 || f > 0xDFFF) t[lo + i] = f;
            }
        };
        map(0, 0xD800);
        map(0xE000, 0x10000);
        // Simple folds (Unicode CaseFolding.txt, status C/S) that upper/lower round trips may miss.
        static const uint16_t kExtra[][2] = {
            { 0x00B5, 0x03BC }, { 0x017F, 0x0073 }, { 0x0345, 0x03B9 }, { 0x03C2, 0x03C3 }, { 0x03D0, 0x03B2 },
            { 0x03D1, 0x03B8 }, { 0x03D5, 0x03C6 }, { 0x03D6, 0x03C0 }, { 0x03F0, 0x03BA }, { 0x03F1, 0x03C1 },
            { 0x03F4, 0x03B8 }, { 0x03F5, 0x03B5 }, { 0x1E9B, 0x1E61 }, { 0x1E9E, 0x00DF }, { 0x1FBE, 0x03B9 },
            { 0x2126, 0x03C9 }, { 0x212A, 0x006B }, { 0x212B, 0x00E5 },
        };
        for (auto& e : kExtra) t[e[0]] = t[e[1]];
    }
};

} // namespace

const uint16_t* CaseFoldTable() {
    static const FoldTable table;
    return table.t;
}

std::string ToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

std::wstring FromUtf8(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

// ---------------------------------------------------------------------------
Number ParseNumber(const std::string& text, ValueType t, bool hex) {
    Number n;
    std::string s = Trim(text);
    if (s.empty()) return n;

    if (IsFloat(t)) {
        // Accept ',' as decimal separator too.
        for (auto& c : s) if (c == ',') c = '.';
        char* end = nullptr;
        errno = 0;
        double v = strtod(s.c_str(), &end);
        if (end == s.c_str() || *end != '\0' || errno == ERANGE) return n;
        if (s.find_first_of("xX") == std::string::npos) {   // hex floats: no rounding window
            const size_t dot = s.find('.');
            const size_t e = s.find_first_of("eE");
            int frac = 0, exp10 = 0;
            if (dot != std::string::npos) frac = (int)((e == std::string::npos ? s.size() : e) - dot - 1);
            if (e != std::string::npos) exp10 = atoi(s.c_str() + e + 1);
            n.decimals = std::max(0, std::min(300, frac - exp10));   // "1.5e-3" is typed to 4 decimals
        }
        n.f = v;
        n.i = (int64_t)v;
        n.ok = std::isfinite(v);
        return n;
    }

    bool neg = false;
    if (s[0] == '-') { neg = true; s = s.substr(1); }
    else if (s[0] == '+') { s = s.substr(1); }
    if (s.empty()) return n;

    uint64_t mag = 0;
    if (hex) {
        if (!ParseHexU64(s, mag)) return n;
    } else {
        for (char c : s) if (!std::isdigit((unsigned char)c)) return n;
        errno = 0;
        mag = strtoull(s.c_str(), nullptr, 10);
        if (errno == ERANGE) return n;
    }
    if (neg && mag > (1ull << 63)) return n;   // below INT64_MIN
    const int64_t v = neg ? (int64_t)(0 - mag) : (int64_t)mag;

    // Range check: allow both the signed and unsigned interpretation of the width.
    switch (t) {
        case ValueType::U8:  if (v < -128 || v > 255) return n; break;
        case ValueType::I16: if (v < -32768 || v > 65535) return n; n.overSigned = v > 32767; break;
        case ValueType::I32: if (v < (int64_t)INT32_MIN || v > (int64_t)UINT32_MAX) return n; n.overSigned = v > INT32_MAX; break;
        case ValueType::I64: n.overSigned = !neg && mag > (uint64_t)INT64_MAX; break;
        default: break;
    }
    n.i = v;
    n.f = (double)v;
    n.ok = true;
    return n;
}

bool EncodeValue(const std::string& text, ValueType t, bool hex, std::vector<uint8_t>& out) {
    out.clear();
    if (t == ValueType::StrA) {
        out.assign(text.begin(), text.end());
        return !out.empty();
    }
    if (t == ValueType::StrW) {
        std::wstring w = FromUtf8(text);
        out.resize(w.size() * 2);
        memcpy(out.data(), w.data(), out.size());
        return !out.empty();
    }
    Number n = ParseNumber(text, t, hex);
    if (!n.ok) return false;
    out.resize(ValueTypeSize(t));
    switch (t) {
        case ValueType::U8:  { uint8_t v = (uint8_t)n.i;  memcpy(out.data(), &v, 1); break; }
        case ValueType::I16: { int16_t v = (int16_t)n.i;  memcpy(out.data(), &v, 2); break; }
        case ValueType::I32: { int32_t v = (int32_t)n.i;  memcpy(out.data(), &v, 4); break; }
        case ValueType::I64: { int64_t v = n.i;           memcpy(out.data(), &v, 8); break; }
        case ValueType::F32: { float v = (float)n.f;      memcpy(out.data(), &v, 4); break; }
        case ValueType::F64: { double v = n.f;            memcpy(out.data(), &v, 8); break; }
        default: return false;
    }
    return true;
}

std::string FormatValue(const uint8_t* p, size_t len, ValueType t, bool hex) {
    char buf[64];
    switch (t) {
        case ValueType::U8: {
            uint8_t v; memcpy(&v, p, 1);
            snprintf(buf, sizeof(buf), hex ? "%02X" : "%u", (unsigned)v);
            return buf;
        }
        case ValueType::I16: {
            int16_t v; memcpy(&v, p, 2);
            if (hex) snprintf(buf, sizeof(buf), "%04X", (unsigned)(uint16_t)v);
            else     snprintf(buf, sizeof(buf), "%d", (int)v);
            return buf;
        }
        case ValueType::I32: {
            int32_t v; memcpy(&v, p, 4);
            if (hex) snprintf(buf, sizeof(buf), "%08X", (unsigned)v);
            else     snprintf(buf, sizeof(buf), "%d", v);
            return buf;
        }
        case ValueType::I64: {
            int64_t v; memcpy(&v, p, 8);
            if (hex) snprintf(buf, sizeof(buf), "%016llX", (unsigned long long)v);
            else     snprintf(buf, sizeof(buf), "%lld", (long long)v);
            return buf;
        }
        case ValueType::F32: {
            float v; memcpy(&v, p, 4);
            snprintf(buf, sizeof(buf), "%.7g", (double)v);
            return buf;
        }
        case ValueType::F64: {
            double v; memcpy(&v, p, 8);
            snprintf(buf, sizeof(buf), "%.15g", v);
            return buf;
        }
        case ValueType::StrA: {
            std::string s;
            for (size_t i = 0; i < len && p[i]; ++i) s.push_back((p[i] >= 0x20 && p[i] != 0x7F) ? (char)p[i] : '.');
            return s;
        }
        case ValueType::StrW: {
            std::wstring w;
            for (size_t i = 0; i + 1 < len; i += 2) {
                wchar_t c = (wchar_t)(p[i] | (p[i + 1] << 8));
                if (!c) break;
                w.push_back(c < 0x20 ? L'.' : c);
            }
            return ToUtf8(w);
        }
        default: return "?";
    }
}

} // namespace sieve
