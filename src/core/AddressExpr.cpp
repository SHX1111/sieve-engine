#include "AddressExpr.h"
#include "Process.h"
#include "Types.h"

#include <cctype>

namespace sieve {

// Offsets wrap modulo 2^64 like the pointer arithmetic they feed ("-8000000000000000" = INT64_MIN).
static bool ParseSignedHex(const std::string& in, int64_t& out) {
    std::string s = Trim(in);
    bool neg = false;
    if (!s.empty() && (s[0] == '-' || s[0] == '+')) { neg = s[0] == '-'; s = Trim(s.substr(1)); }
    uint64_t v;
    if (!ParseHexU64(s, v)) return false;
    out = (int64_t)(neg ? 0 - v : v);   // unsigned negation: no overflow
    return true;
}

std::optional<AddressExpr> AddressExpr::Parse(const std::string& text) {
    AddressExpr e;
    // "My Game.exe"+10 : a quoted module name may hold anything; "" inside the quotes is one ".
    // Read it before splitting on "->" so a '>' in the name is not taken as a step.
    std::string body = text;
    bool quoted = false;
    size_t i0 = 0;
    while (i0 < text.size() && std::isspace((unsigned char)text[i0])) ++i0;
    if (i0 < text.size() && text[i0] == '"') {
        size_t i = i0 + 1;
        for (;; ++i) {
            if (i >= text.size()) return std::nullopt;   // no closing quote
            if (text[i] == '"') {
                if (i + 1 < text.size() && text[i + 1] == '"') { e.module.push_back('"'); ++i; continue; }
                break;
            }
            e.module.push_back(text[i]);
        }
        quoted = true;
        body = text.substr(i + 1);
    }

    // Split on "->" (also accept '>' alone).
    std::vector<std::string> parts;
    std::string cur;
    for (size_t i = 0; i < body.size(); ++i) {
        if (body[i] == '-' && i + 1 < body.size() && body[i + 1] == '>') { parts.push_back(cur); cur.clear(); ++i; continue; }
        if (body[i] == '>') { parts.push_back(cur); cur.clear(); continue; }
        cur.push_back(body[i]);
    }
    parts.push_back(cur);

    std::string head = Trim(parts[0]);
    if (quoted) {
        if (!head.empty()) {
            int64_t off;
            if (!ParseSignedHex(head, off)) return std::nullopt;
            e.base = (uint64_t)off;
        }
    } else {
        if (head.empty()) return std::nullopt;
        size_t plus = head.find_last_of("+-");
        uint64_t whole;
        if (ParseHexU64(head, whole)) {
            e.base = whole;
        } else if (int64_t off; plus != std::string::npos && plus > 0 && ParseSignedHex(head.substr(plus), off)) {
            std::string left = Trim(head.substr(0, plus));
            uint64_t leftNum;
            if (ParseHexU64(left, leftNum)) e.base = leftNum + (uint64_t)off;   // 7FF000+10
            else { e.module = left; e.base = (uint64_t)off; }
        } else {
            e.module = head;   // bare module name = its base
        }
    }
    for (size_t i = 1; i < parts.size(); ++i) {
        int64_t off;
        if (!ParseSignedHex(parts[i], off)) return std::nullopt;
        e.offsets.push_back(off);
    }
    return e;
}

std::string AddressExpr::ToString() const {
    std::string s;
    if (!module.empty()) {
        // Quote whatever the unquoted form would read differently (separators, spaces, a hex-looking name).
        uint64_t asHex;
        bool quote = ParseHexU64(module, asHex);
        for (char c : module) quote |= c == '+' || c == '-' || c == '>' || c == '"' || std::isspace((unsigned char)c);
        if (quote) {
            s = "\"";
            for (char c : module) s += c == '"' ? std::string("\"\"") : std::string(1, c);
            s += "\"";
        } else {
            s = module;
        }
        s += "+" + Hex(base);
    } else {
        s = Hex(base);
    }
    for (int64_t o : offsets) s += o < 0 ? " -> -" + Hex(0 - (uint64_t)o) : " -> " + Hex((uint64_t)o);
    return s;
}

bool AddressExpr::Resolve(const Process& proc, uint64_t& out, std::vector<uint64_t>* chain) const {
    uint64_t p = base;
    if (!module.empty()) {
        auto m = proc.FindModule(module);
        if (!m) return false;
        p = m->base + base;
    }
    if (chain) { chain->clear(); chain->push_back(p); }
    for (int64_t o : offsets) {
        uint64_t v;
        if (!proc.ReadPointer(p, v)) return false;
        p = v + (uint64_t)o;
        if (chain) chain->push_back(p);
    }
    out = p;
    return true;
}

} // namespace sieve
