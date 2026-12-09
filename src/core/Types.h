// Sieve — memory scanner
// Types.h : value types, parsing/formatting helpers shared by every module.
#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace sieve {

// ---------------------------------------------------------------------------
// Value types
// ---------------------------------------------------------------------------
enum class ValueType : uint8_t {
    U8 = 0,   // 1 byte, unsigned
    I16,      // 2 bytes, signed
    I32,      // 4 bytes, signed
    I64,      // 8 bytes, signed
    F32,      // float
    F64,      // double
    StrA,     // ASCII / UTF-8 text
    StrW,     // UTF-16LE text
    Count
};

const char* ValueTypeName(ValueType t);       // UI label (Korean)
const char* ValueTypeTag(ValueType t);        // stable short tag for files ("i32", "f32", ...)
bool        ValueTypeFromTag(const std::string& tag, ValueType& out);
size_t      ValueTypeSize(ValueType t);       // 0 for strings (variable length)
inline bool IsString(ValueType t)  { return t == ValueType::StrA || t == ValueType::StrW; }
inline bool IsFloat(ValueType t)   { return t == ValueType::F32 || t == ValueType::F64; }
inline bool IsNumeric(ValueType t) { return !IsString(t); }
uint32_t    DefaultAlignment(ValueType t);

// ---------------------------------------------------------------------------
// Scan modes
// ---------------------------------------------------------------------------
enum class ScanMode : uint8_t {
    Exact = 0,
    Greater,
    Less,
    Between,
    Unknown,       // first scan only: "unknown initial value"
    Increased,     // next scan only
    Decreased,
    IncreasedBy,
    DecreasedBy,
    Changed,
    Unchanged,
    Count
};

const char* ScanModeName(ScanMode m);
bool ModeAllowedFirst(ScanMode m);
bool ModeAllowedNext(ScanMode m);
int  ModeOperandCount(ScanMode m);   // 0, 1 or 2 user values

// ---------------------------------------------------------------------------
// Parsed numeric operand
// ---------------------------------------------------------------------------
struct Number {
    bool     ok = false;
    int64_t  i = 0;         // integer view (also filled for floats, truncated)
    double   f = 0.0;       // floating view
    int      decimals = 0;  // digits after '.' (minus the exponent), used for rounded float compare
    bool     overSigned = false;   // integer only fits the unsigned reading of its width (e.g. 40000 as 2 bytes)
};

Number ParseNumber(const std::string& text, ValueType t, bool hex);

// Encode user text into the raw bytes that would be written into memory.
bool EncodeValue(const std::string& text, ValueType t, bool hex, std::vector<uint8_t>& out);

// Format raw bytes for display. `len` is only used for strings.
std::string FormatValue(const uint8_t* p, size_t len, ValueType t, bool hex);

// ---------------------------------------------------------------------------
// Misc helpers
// ---------------------------------------------------------------------------
std::string  ToUtf8(const std::wstring& w);
std::wstring FromUtf8(const std::string& s);
std::string  Hex(uint64_t v, int minDigits = 0);
std::string  HexBytes(const uint8_t* p, size_t n);
bool         ParseHexU64(const std::string& s, uint64_t& out);
std::string  Trim(const std::string& s);
std::string  ToLowerAscii(std::string s);
std::string  FormatCount(uint64_t n);   // 1,234,567
// First byte in [p, end) equal to a or b (pass a twice for one byte); nullptr if none. SSE2.
const uint8_t* FindByte(const uint8_t* p, const uint8_t* end, uint8_t a, uint8_t b);
// First byte in [p, end) equal to any of keys[0..n); SSE2 up to 4 keys.
const uint8_t* FindAnyByte(const uint8_t* p, const uint8_t* end, const uint8_t* keys, size_t n);
// Simple Unicode case folding of one UTF-16 code unit (65536 entries, built once, thread-safe).
// Two units are equal ignoring case when their entries are equal. Surrogates map to themselves.
const uint16_t* CaseFoldTable();

} // namespace sieve
