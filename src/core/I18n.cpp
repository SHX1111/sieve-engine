#include "I18n.h"

#include <cctype>
#include <cstring>

#include <windows.h>

#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string_view>
#include <unordered_map>

namespace sieve {

namespace {

std::atomic<Lang> g_lang{ Lang::Ko };

struct Pair { const char* ko; const char* en; };
const Pair kEnglish[] = {
#include "I18nEn.inc"
};

const std::unordered_map<std::string_view, const char*>& Table() {
    static const std::unordered_map<std::string_view, const char*> table = [] {
        std::unordered_map<std::string_view, const char*> t;
        t.reserve(sizeof(kEnglish) / sizeof(kEnglish[0]));
        for (const Pair& p : kEnglish) t.emplace(std::string_view(p.ko), p.en);
        return t;
    }();
    return table;
}

std::mutex g_cacheMutex;
std::unordered_map<std::string, std::string> g_composed;   // "translated##id" strings (node storage: pointers stay valid)
constexpr size_t kMaxComposed = 8192;                      // ids built at runtime must not grow it forever

// printf conversions of a format string, e.g. "%s|%zu|%.1f" ("%%" and stray '%' skipped).
std::string Conversions(const char* f) {
    std::string out;
    for (const char* p = f; *p; ++p) {
        if (*p != '%') continue;
        const char* q = p + 1;
        if (*q == '%') { p = q; continue; }
        while (*q && strchr("-+ #0", *q)) ++q;
        if (*q == '*') ++q; else while (*q >= '0' && *q <= '9') ++q;
        if (*q == '.') { ++q; if (*q == '*') ++q; else while (*q >= '0' && *q <= '9') ++q; }
        if (!strncmp(q, "I64", 3) || !strncmp(q, "I32", 3)) q += 3;
        else if (!strncmp(q, "hh", 2) || !strncmp(q, "ll", 2)) q += 2;
        else if (*q && strchr("hlzjtLI", *q)) ++q;
        if (!*q || !strchr("diouxXeEfFgGaAcspn", *q)) continue;   // not a conversion
        if (!out.empty()) out += '|';
        out.append(p, (size_t)(q - p) + 1);
        p = q;
    }
    return out;
}

} // namespace

void SetLanguage(Lang lang) { g_lang = lang; }
Lang Language() { return g_lang; }

Lang SystemLanguage() { return PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_KOREAN ? Lang::Ko : Lang::En; }

Lang LanguageFromSetting(const std::string& s) {
    if (s == "ko") return Lang::Ko;
    if (s == "en") return Lang::En;
    return SystemLanguage();
}

const char* T(const char* ko) {
    if (!ko || g_lang == Lang::Ko || !*ko) return ko;
    const std::string_view key(ko);
    const auto& table = Table();
    auto it = table.find(key);
    if (it != table.end()) return it->second;
    const size_t id = key.find("##");
    if (id != std::string_view::npos && id > 0) {
        auto base = table.find(key.substr(0, id));
        if (base != table.end()) {
            std::lock_guard<std::mutex> lock(g_cacheMutex);
            auto it = g_composed.find(std::string(key));
            if (it == g_composed.end()) {
                if (g_composed.size() >= kMaxComposed) return ko;   // untranslated rather than unbounded
                it = g_composed.emplace(std::string(key), std::string(base->second) + std::string(key.substr(id))).first;
            }
            return it->second.c_str();
        }
    }
    return ko;
}

std::string T(const std::string& ko) { return T(ko.c_str()); }

// English counts: "1 threads" -> "1 thread" for the nouns the table uses with a number in front.
static void SingularizeOnes(std::string& s) {
    static const std::pair<const char*, const char*> kNouns[] = {
        { "scan threads", "scan thread" }, { "threads", "thread" }, { "candidates", "candidate" }, { "entries", "entry" },
        { "paths", "path" }, { "hits", "hit" }, { "items", "item" }, { "cheats", "cheat" }, { "bytes", "byte" },
        { "results", "result" }, { "handles", "handle" }, { "regions", "region" }, { "matches", "match" }, { "values", "value" },
    };
    for (size_t i = s.find("1 "); i != std::string::npos; i = s.find("1 ", i + 1)) {
        if (i > 0 && (std::isdigit((unsigned char)s[i - 1]) || s[i - 1] == '.' || s[i - 1] == ',')) continue;
        for (const auto& [plural, single] : kNouns) {
            const size_t n = std::strlen(plural);
            if (s.compare(i + 2, n, plural) != 0) continue;
            const size_t end = i + 2 + n;
            if (end < s.size() && std::isalpha((unsigned char)s[end])) continue;
            s.replace(i + 2, n, single);
            break;
        }
    }
}

std::string Tf(const char* koFormat, ...) {
    const char* fmt = T(koFormat);
    if (!fmt) return {};
    char buf[1024];
    va_list args;
    va_start(args, koFormat);
    va_list again;
    va_copy(again, args);
    const int n = vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    std::string out;
    if (n >= 0 && (size_t)n < sizeof(buf)) {
        out.assign(buf, (size_t)n);
    } else if (n >= 0) {
        out.assign((size_t)n + 1, '\0');
        vsnprintf(&out[0], out.size(), fmt, again);
        out.resize((size_t)n);
    } else {
        // A pre-C99 vsnprintf reports truncation as -1: grow until it fits (bounded).
        for (size_t cap = sizeof(buf) * 4; cap <= (16u << 20); cap *= 4) {
            out.assign(cap, '\0');
            va_list ap;
            va_copy(ap, again);
            const int m = vsnprintf(&out[0], cap, fmt, ap);
            va_end(ap);
            if (m >= 0 && (size_t)m < cap) { out.resize((size_t)m); break; }
            out.clear();
        }
    }
    va_end(again);
    if (Language() == Lang::En && out.find("1 ") != std::string::npos) SingularizeOnes(out);
    return out;
}

std::vector<std::string> I18nSelfCheck() {
    std::vector<std::string> bad;
    std::unordered_map<std::string_view, const char*> seen;
    for (const Pair& p : kEnglish) {
        if (Conversions(p.ko) != Conversions(p.en)) bad.push_back(std::string("format: ") + p.ko);
        auto ins = seen.emplace(std::string_view(p.ko), p.en);
        if (!ins.second && strcmp(ins.first->second, p.en) != 0) bad.push_back(std::string("duplicate: ") + p.ko);
    }
    return bad;
}

} // namespace sieve
