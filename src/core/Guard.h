// Guard.h : Safe by Design — decides which processes Sieve may attach to.
//
// Sieve is for single-player games and your own programs. Before attaching (and periodically while
// attached) the app asks the guard about the target:
//
//   Block  - an anti-cheat module is loaded in the process, the game folder ships an anti-cheat AND
//            that anti-cheat's service is running, the game is known to be online-only, or the
//            process is a Windows-critical / security product / Sieve itself.
//   Warn   - the game folder ships an anti-cheat but it isn't running (typical "offline mode, EAC
//            off" launch). Allowed, with a reminder; a later module check still blocks if it loads.
//   Allow  - everything else.
//
// Blocking protects the user's accounts and keeps Sieve out of multiplayer cheating. The lists are
// data, not detection evasion: nothing here hides Sieve from anti-cheat software.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace sieve {

class Process;

enum class GuardLevel { Allow, Warn, Block };
enum class GuardReason { None, AntiCheatLoaded, AntiCheatRunning, AntiCheatInstalled, OnlineGame, SystemProcess, SecurityProduct, Self };

struct GuardResult {
    GuardLevel  level = GuardLevel::Allow;
    GuardReason reason = GuardReason::None;
    std::string what;     // anti-cheat / product / game family, e.g. "EasyAntiCheat"
    bool Blocked() const { return level == GuardLevel::Block; }
};

// Pure classifiers (unit-tested).
GuardResult GuardClassifyName(const std::wstring& exeName);
GuardResult GuardClassifyModules(const std::vector<std::wstring>& moduleNames);
// Anti-cheat files near the game's exe (the exe folder and up to three parents, stopping at shared
// folders such as Program Files or AppData). `runningExeNames` is the list of running process names
// (any case), used to tell "installed" from "running".
GuardResult GuardClassifyFolder(const std::wstring& exePath, const std::vector<std::wstring>& runningExeNames);

// Before opening: name, folder (+ running services), Windows-critical flag, self. An empty `path`
// is looked up from the pid.
GuardResult GuardCheckBeforeOpen(uint32_t pid, const std::wstring& name, const std::wstring& path);
// After opening (and periodically): modules loaded in the process.
GuardResult GuardCheckModules(const Process& p);

// Short Korean explanation for toasts / tooltips.
std::string GuardMessage(const GuardResult& r);
std::string GuardTag(const GuardResult& r);   // one or two words for a badge

} // namespace sieve
