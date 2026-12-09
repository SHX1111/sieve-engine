// I18n.h : UI language (Korean source strings, English translation table).
//
// Every user-facing string in Sieve is written in Korean and passed through T(). With English
// selected, T() returns the translation from I18nEn.inc (keyed by the exact Korean text); with
// Korean, or for a string that has no translation, it returns the input unchanged. A "##id" suffix
// (ImGui ID) is kept as is. Tf() is printf-style: the format string is translated first, so word
// order can differ between languages ("후보 %s개" -> "%s candidates").
//
// The language is chosen once at startup (Settings → Language: automatic / 한국어 / English);
// automatic follows the Windows display language.
#pragma once
#include <string>
#include <vector>

namespace sieve {

enum class Lang { Ko, En };

void        SetLanguage(Lang lang);
Lang        Language();
Lang        SystemLanguage();               // Korean Windows -> Ko, everything else -> En
Lang        LanguageFromSetting(const std::string& setting);   // "auto" | "ko" | "en"

const char* T(const char* ko);
std::string T(const std::string& ko);
std::string Tf(const char* koFormat, ...)
#if defined(__GNUC__)
    __attribute__((format(gnu_printf, 1, 2)))
#endif
    ;
// For strings the table can't key (embedded NULs, e.g. file-dialog filters).
inline const char* T2(const char* ko, const char* en) { return Language() == Lang::En ? en : ko; }
inline const wchar_t* T2W(const wchar_t* ko, const wchar_t* en) { return Language() == Lang::En ? en : ko; }

// Table problems (tests): an English format whose printf conversions differ from the Korean one
// (wrong vararg types at runtime), or a Korean key listed twice with different translations.
std::vector<std::string> I18nSelfCheck();

} // namespace sieve
