// Process.h : attaching to a process, memory I/O and module bookkeeping.
#pragma once
#include <windows.h>

#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace sieve {

struct ProcessEntry {
    uint32_t     pid = 0;
    std::wstring name;
    std::wstring windowTitle;   // first visible top-level window, if any
    std::wstring path;          // full image path (empty when access is denied)
    bool         is32 = false;  // WOW64 (32-bit on 64-bit Windows)
    bool         accessible = true;
};

struct ModuleInfo {
    std::wstring name;
    std::wstring path;
    uint64_t     base = 0;
    uint64_t     size = 0;
    bool Contains(uint64_t a) const { return a >= base && a < base + size; }
};

class Process {
public:
    Process() = default;
    ~Process() { Close(); }
    Process(const Process&) = delete;
    Process& operator=(const Process&) = delete;

    static std::vector<ProcessEntry> List();
    static bool EnableDebugPrivilege();

    bool Open(uint32_t pid, std::string* error = nullptr);
    void Close();

    bool               IsOpen() const { return handle_ != nullptr; }
    bool               IsAlive() const;
    uint32_t           Pid() const { return pid_; }
    const std::wstring& Name() const { return name_; }
    bool               Is32() const { return is32_; }
    int                PointerSize() const { return is32_ ? 4 : 8; }
    HANDLE             Handle() const { return handle_; }
    uint64_t           MaxUserAddress() const;

    // Memory I/O. Read returns number of bytes copied (0 on failure).
    size_t Read(uint64_t addr, void* buf, size_t n) const;
    bool   ReadExact(uint64_t addr, void* buf, size_t n) const { return Read(addr, buf, n) == n; }
    bool   ReadPointer(uint64_t addr, uint64_t& out) const;
    // Writes; temporarily lifts page protection if the plain write fails.
    bool   Write(uint64_t addr, const void* buf, size_t n) const;

    // Modules (thread-safe copies).
    void                     RefreshModules();
    std::vector<ModuleInfo>  Modules() const;
    std::optional<ModuleInfo> ModuleAt(uint64_t addr) const;
    std::optional<ModuleInfo> FindModule(const std::string& utf8Name) const;  // case-insensitive
    std::optional<ModuleInfo> MainModule() const;

    // "game.exe+1A2B0" when inside a module, otherwise plain hex.
    std::string FormatAddress(uint64_t addr) const;

private:
    HANDLE       handle_ = nullptr;
    uint32_t     pid_ = 0;
    std::wstring name_;
    bool         is32_ = false;

    mutable std::mutex      modMutex_;
    std::vector<ModuleInfo> modules_;   // sorted by base
};

// Reads [addr, addr+n). If one read fails, reads page by page: unreadable pages are zero-filled and
// flagged in `bad` (one entry per 4 KiB page from addr's page; left empty when all was read).
// Returns false if nothing at all could be read.
bool ReadTolerant(const Process& p, uint64_t addr, size_t n, uint8_t* buf, std::vector<uint8_t>& bad);
// True if [at, at+len) touches no page ReadTolerant flagged (readBase = the addr given to it).
bool SpanReadable(const std::vector<uint8_t>& bad, uint64_t readBase, uint64_t at, size_t len);

} // namespace sieve
