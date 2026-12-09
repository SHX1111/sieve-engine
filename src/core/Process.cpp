#include "Process.h"
#include "I18n.h"
#include "Types.h"

#include <tlhelp32.h>

#include <algorithm>
#include <cstring>
#include <unordered_map>
#include <cwctype>

namespace sieve {

namespace {

struct WindowScan { std::unordered_map<DWORD, std::wstring>* titles; };

BOOL CALLBACK EnumWindowsProc(HWND hwnd, LPARAM lp) {
    auto* ws = reinterpret_cast<WindowScan*>(lp);
    if (!IsWindowVisible(hwnd) || GetWindow(hwnd, GW_OWNER) != nullptr) return TRUE;
    wchar_t title[256];
    int n = GetWindowTextW(hwnd, title, 256);
    if (n <= 0) return TRUE;
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    auto& slot = (*ws->titles)[pid];
    if (slot.empty()) slot.assign(title, n);
    return TRUE;
}

std::wstring BaseName(const std::wstring& path) {
    size_t p = path.find_last_of(L"\\/");
    return p == std::wstring::npos ? path : path.substr(p + 1);
}

bool IEquals(const std::wstring& a, const std::wstring& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (std::towlower(a[i]) != std::towlower(b[i])) return false;
    return true;
}

} // namespace

// ---------------------------------------------------------------------------
std::vector<ProcessEntry> Process::List() {
    std::vector<ProcessEntry> out;

    std::unordered_map<DWORD, std::wstring> titles;
    WindowScan ws{ &titles };
    EnumWindows(EnumWindowsProc, reinterpret_cast<LPARAM>(&ws));

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    const DWORD self = GetCurrentProcessId();
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == 0 || pe.th32ProcessID == self) continue;
            ProcessEntry e;
            e.pid = pe.th32ProcessID;
            e.name = pe.szExeFile;
            auto it = titles.find(pe.th32ProcessID);
            if (it != titles.end()) e.windowTitle = it->second;
            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (h) {
                BOOL wow = FALSE;
                IsWow64Process(h, &wow);
                e.is32 = wow != FALSE;
                wchar_t path[MAX_PATH * 2];
                DWORD len = MAX_PATH * 2;
                if (QueryFullProcessImageNameW(h, 0, path, &len)) e.path.assign(path, len);
                CloseHandle(h);
            } else {
                e.accessible = false;
            }
            out.push_back(std::move(e));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return out;
}

bool Process::EnableDebugPrivilege() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return false;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    bool ok = LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &tp.Privileges[0].Luid) &&
              AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr) &&
              GetLastError() == ERROR_SUCCESS;
    CloseHandle(token);
    return ok;
}

// ---------------------------------------------------------------------------
bool Process::Open(uint32_t pid, std::string* error) {
    Close();
    const DWORD access = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
                         PROCESS_QUERY_INFORMATION | SYNCHRONIZE;
    HANDLE h = OpenProcess(access, FALSE, pid);
    if (!h) {
        if (error) *error = T("프로세스를 열 수 없습니다 (오류 ") + std::to_string(GetLastError()) +
                            T("). 관리자 권한으로 실행해 보세요.");
        return false;
    }
    handle_ = h;
    pid_ = pid;

    wchar_t path[MAX_PATH * 2];
    DWORD len = MAX_PATH * 2;
    if (QueryFullProcessImageNameW(h, 0, path, &len)) name_ = BaseName(std::wstring(path, len));
    else name_ = L"pid " + std::to_wstring(pid);

    BOOL wow = FALSE;
    IsWow64Process(h, &wow);
    is32_ = wow != FALSE;

    RefreshModules();
    return true;
}

void Process::Close() {
    if (handle_) CloseHandle(handle_);
    handle_ = nullptr;
    pid_ = 0;
    name_.clear();
    std::lock_guard<std::mutex> lk(modMutex_);
    modules_.clear();
}

bool Process::IsAlive() const {
    if (!handle_) return false;
    return WaitForSingleObject(handle_, 0) == WAIT_TIMEOUT;
}

uint64_t Process::MaxUserAddress() const {
    return is32_ ? 0xFFFFFFFFull : 0x7FFFFFFEFFFFull;
}

size_t Process::Read(uint64_t addr, void* buf, size_t n) const {
    if (!handle_ || n == 0) return 0;
    SIZE_T got = 0;
    if (!ReadProcessMemory(handle_, reinterpret_cast<LPCVOID>(addr), buf, n, &got)) {
        // ERROR_PARTIAL_COPY: report what we have, caller decides.
        return GetLastError() == ERROR_PARTIAL_COPY ? (size_t)got : 0;
    }
    return (size_t)got;
}

bool ReadTolerant(const Process& p, uint64_t addr, size_t n, uint8_t* buf, std::vector<uint8_t>& bad) {
    constexpr uint64_t kPage = 4096;
    bad.clear();
    if (n == 0) return false;
    if (p.Read(addr, buf, n) == n) return true;
    const uint64_t first = addr & ~(kPage - 1);
    const uint64_t last = (addr + n - 1) & ~(kPage - 1);
    const size_t pages = (size_t)((last - first) / kPage) + 1;
    bad.assign(pages, 0);
    bool any = false;
    for (size_t i = 0; i < pages; ++i) {
        const uint64_t pa = first + i * kPage;
        const uint64_t lo = std::max(pa, addr), hi = std::min(pa + kPage, addr + n);
        const size_t len = (size_t)(hi - lo);
        if (p.Read(lo, buf + (lo - addr), len) == len) any = true;
        else { bad[i] = 1; memset(buf + (lo - addr), 0, len); }
    }
    return any;
}

bool SpanReadable(const std::vector<uint8_t>& bad, uint64_t readBase, uint64_t at, size_t len) {
    constexpr uint64_t kPage = 4096;
    if (bad.empty() || len == 0) return true;
    const uint64_t first = readBase & ~(kPage - 1);
    const size_t p0 = (size_t)((at - first) / kPage), p1 = (size_t)((at + len - 1 - first) / kPage);
    for (size_t i = p0; i <= p1 && i < bad.size(); ++i)
        if (bad[i]) return false;
    return true;
}

bool Process::ReadPointer(uint64_t addr, uint64_t& out) const {
    if (is32_) {
        uint32_t v = 0;
        if (!ReadExact(addr, &v, 4)) return false;
        out = v;
        return true;
    }
    return ReadExact(addr, &out, 8);
}

bool Process::Write(uint64_t addr, const void* buf, size_t n) const {
    if (!handle_ || n == 0) return false;
    SIZE_T put = 0;
    if (WriteProcessMemory(handle_, reinterpret_cast<LPVOID>(addr), buf, n, &put) && put == n) return true;

    // Read-only / code page: lift protection for the duration of the write.
    DWORD old = 0;
    if (!VirtualProtectEx(handle_, reinterpret_cast<LPVOID>(addr), n, PAGE_EXECUTE_READWRITE, &old)) return false;
    bool ok = WriteProcessMemory(handle_, reinterpret_cast<LPVOID>(addr), buf, n, &put) && put == n;
    DWORD tmp = 0;
    VirtualProtectEx(handle_, reinterpret_cast<LPVOID>(addr), n, old, &tmp);
    FlushInstructionCache(handle_, reinterpret_cast<LPCVOID>(addr), n);
    return ok;
}

// ---------------------------------------------------------------------------
void Process::RefreshModules() {
    std::vector<ModuleInfo> mods;
    if (handle_) {
        HANDLE snap = INVALID_HANDLE_VALUE;
        for (int attempt = 0; attempt < 5 && snap == INVALID_HANDLE_VALUE; ++attempt) {
            snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid_);
            if (snap == INVALID_HANDLE_VALUE && GetLastError() != ERROR_BAD_LENGTH) break;
        }
        if (snap != INVALID_HANDLE_VALUE) {
            MODULEENTRY32W me{};
            me.dwSize = sizeof(me);
            if (Module32FirstW(snap, &me)) {
                do {
                    ModuleInfo m;
                    m.name = me.szModule;
                    m.path = me.szExePath;
                    m.base = reinterpret_cast<uint64_t>(me.modBaseAddr);
                    m.size = me.modBaseSize;
                    mods.push_back(std::move(m));
                } while (Module32NextW(snap, &me));
            }
            CloseHandle(snap);
        }
    }
    std::sort(mods.begin(), mods.end(), [](const ModuleInfo& a, const ModuleInfo& b) { return a.base < b.base; });
    std::lock_guard<std::mutex> lk(modMutex_);
    modules_ = std::move(mods);
}

std::vector<ModuleInfo> Process::Modules() const {
    std::lock_guard<std::mutex> lk(modMutex_);
    return modules_;
}

std::optional<ModuleInfo> Process::ModuleAt(uint64_t addr) const {
    std::lock_guard<std::mutex> lk(modMutex_);
    auto it = std::upper_bound(modules_.begin(), modules_.end(), addr,
                               [](uint64_t a, const ModuleInfo& m) { return a < m.base; });
    if (it == modules_.begin()) return std::nullopt;
    --it;
    if (it->Contains(addr)) return *it;
    return std::nullopt;
}

std::optional<ModuleInfo> Process::FindModule(const std::string& utf8Name) const {
    std::wstring w = FromUtf8(utf8Name);
    std::lock_guard<std::mutex> lk(modMutex_);
    for (auto& m : modules_)
        if (IEquals(m.name, w)) return m;
    return std::nullopt;
}

std::optional<ModuleInfo> Process::MainModule() const {
    std::lock_guard<std::mutex> lk(modMutex_);
    for (auto& m : modules_)
        if (IEquals(m.name, name_)) return m;
    if (!modules_.empty()) return modules_.front();
    return std::nullopt;
}

std::string Process::FormatAddress(uint64_t addr) const {
    if (auto m = ModuleAt(addr)) return ToUtf8(m->name) + "+" + Hex(addr - m->base);
    return Hex(addr, is32_ ? 8 : 12);
}

} // namespace sieve
