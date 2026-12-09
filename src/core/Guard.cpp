#include "Guard.h"
#include "Process.h"
#include "I18n.h"

#include <windows.h>

#include <algorithm>
#include <cwctype>

namespace sieve {

namespace {

std::wstring Lower(std::wstring s) {
    for (auto& c : s) c = (wchar_t)std::towlower(c);
    return s;
}

// Lowercase patterns: "name" exact, "prefix*" prefix, "*suffix" suffix. Anchored, never substring.
bool Match(const std::wstring& n, const wchar_t* pat) {
    if (!pat || !*pat) return false;
    const size_t len = wcslen(pat);
    if (pat[len - 1] == L'*') return n.size() >= len - 1 && n.compare(0, len - 1, pat, len - 1) == 0;
    if (pat[0] == L'*') return n.size() >= len - 1 && n.compare(n.size() - (len - 1), len - 1, pat + 1) == 0;
    return n == pat;
}

struct AntiCheat {
    const char*    name;
    const wchar_t* modules[8];    // lowercase module-name patterns (see Match)
    const wchar_t* files[6];      // files or folders shipped next to the game (case-insensitive)
    const wchar_t* services[6];   // lowercase process names of its running service / launcher
};

const AntiCheat kAntiCheats[] = {
    { "EasyAntiCheat", { L"easyanticheat*" },
      { L"EasyAntiCheat", L"start_protected_game.exe", L"EasyAntiCheat_EOS_Setup.exe", L"EasyAntiCheat_Setup.exe" },
      { L"easyanticheat.exe", L"easyanticheat_eos.exe" } },
    { "BattlEye", { L"beclient*" }, { L"BattlEye", L"BEService.exe", L"BEService_x64.exe" }, { L"beservice.exe", L"beservice_x64.exe" } },
    { "Riot Vanguard", { L"vgk.sys" }, {}, { L"vgc.exe", L"vgtray.exe" } },
    { "nProtect GameGuard", { L"npgg*", L"gamemon.des", L"gamemon64.des", L"gameguard.des" }, { L"GameGuard" },
      { L"gamemon.des", L"gamemon64.des", L"gameguard.des" } },
    { "XIGNCODE3", { L"*.xem", L"xigncode*" }, { L"XIGNCODE", L"x3.xem" }, {} },
    { "Anti-Cheat Expert", { L"ace-base*", L"acebase*", L"ace-csi*", L"ace-ats*", L"tersafe*", L"sguard*" }, { L"AntiCheatExpert" },
      { L"sguard64.exe", L"sguardsvc64.exe", L"ace-tray.exe" } },
    { "EA AntiCheat", { L"eaanticheat*" }, { L"EAAntiCheat.Installer.exe", L"EAAntiCheat.GameServiceLauncher.exe" },
      { L"eaanticheat.gameservice.exe" } },
    { "Denuvo Anti-Cheat", {}, { L"Denuvo Anti-Cheat" }, {} },
    { "PunkBuster", { L"pbcl*", L"pbsv*", L"pbag*" }, {}, { L"pnkbstra.exe", L"pnkbstrb.exe" } },
    { "EQU8", { L"equ8*" }, { L"equ8" }, {} },
    { "BlackCipher", { L"blackcipher*", L"blackcall*", L"nexonguard*", L"*.aes" }, { L"BlackCipher" },
      { L"blackcipher64.aes", L"blackcall64.aes", L"blackcipher.aes", L"blackcall.aes" } },
    { "HackShield", { L"ehsvc*" }, { L"HShield" }, {} },
    { "HoYoProtect", { L"mhypbase*" }, { L"mhypbase.dll", L"HoYoKProtect.sys", L"mhyprot2.sys", L"mhyprot3.sys" }, {} },
    { "XTrap", { L"xtrap*" }, { L"XTrap" }, {} },
    { "FACEIT", {}, {}, { L"faceitservice.exe", L"faceitclient.exe", L"faceit.exe" } },
    { "ESEA", {}, {}, { L"eseaclient.exe" } },
};

struct Named { const wchar_t* exe; const char* what; };

// Online-only games (or games whose protection runs outside the process, e.g. VAC or a kernel driver).
const Named kOnlineGames[] = {
    { L"robloxplayerbeta.exe", "Roblox" }, { L"windows10universal.exe", "Roblox" }, { L"robloxstudiobeta.exe", "Roblox Studio" },
    { L"valorant-win64-shipping.exe", "VALORANT" }, { L"valorant.exe", "VALORANT" },
    { L"league of legends.exe", "League of Legends" }, { L"leagueclient.exe", "League of Legends" },
    { L"fortniteclient-win64-shipping.exe", "Fortnite" }, { L"cs2.exe", "Counter-Strike 2" }, { L"csgo.exe", "Counter-Strike" },
    { L"dota2.exe", "Dota 2" }, { L"tf_win64.exe", "Team Fortress 2" }, { L"project8.exe", "Deadlock" },
    { L"r5apex.exe", "Apex Legends" }, { L"r5apex_dx12.exe", "Apex Legends" },
    { L"tslgame.exe", "PUBG" }, { L"overwatch.exe", "Overwatch" }, { L"destiny2.exe", "Destiny 2" },
    { L"escapefromtarkov.exe", "Escape from Tarkov" }, { L"rustclient.exe", "Rust" }, { L"lostark.exe", "Lost Ark" },
    { L"maplestory.exe", "MapleStory" }, { L"blackdesert64.exe", "Black Desert" }, { L"genshinimpact.exe", "Genshin Impact" },
    { L"yuanshen.exe", "Genshin Impact" }, { L"starrail.exe", "Honkai: Star Rail" }, { L"zenlesszonezero.exe", "Zenless Zone Zero" },
    { L"bh3.exe", "Honkai Impact 3rd" },
    { L"wow.exe", "World of Warcraft" }, { L"wowclassic.exe", "World of Warcraft" }, { L"ffxiv_dx11.exe", "Final Fantasy XIV" },
    { L"diablo iv.exe", "Diablo IV" }, { L"hearthstone.exe", "Hearthstone" },
    { L"cod.exe", "Call of Duty" }, { L"modernwarfare.exe", "Call of Duty" }, { L"blackopscoldwar.exe", "Call of Duty" },
    { L"rainbowsix.exe", "Rainbow Six Siege" }, { L"rainbowsix_vulkan.exe", "Rainbow Six Siege" }, { L"rainbowsix_be.exe", "Rainbow Six Siege" },
    { L"pathofexile.exe", "Path of Exile" }, { L"pathofexile_x64.exe", "Path of Exile" },
    { L"pathofexilesteam.exe", "Path of Exile" }, { L"pathofexile_x64steam.exe", "Path of Exile" },
    { L"dnf.exe", "Dungeon & Fighter" },
};

// Pseudo-processes and processes whose crash takes Windows (or the session) down with it.
const wchar_t* kSystem[] = {
    L"system", L"registry", L"secure system", L"memory compression", L"memcompression", L"[system process]", L"system idle process",
    L"smss.exe", L"csrss.exe", L"wininit.exe", L"winlogon.exe", L"services.exe", L"lsass.exe", L"lsaiso.exe", L"svchost.exe",
    L"fontdrvhost.exe", L"dwm.exe", L"spoolsv.exe", L"lsm.exe", L"logonui.exe", L"userinit.exe", L"consent.exe", L"wudfhost.exe",
    L"audiodg.exe", L"sgrmbroker.exe",
};

const Named kSecurity[] = {
    { L"msmpeng.exe", "Microsoft Defender" }, { L"nissrv.exe", "Microsoft Defender" }, { L"mpdefendercoreservice.exe", "Microsoft Defender" },
    { L"mpcmdrun.exe", "Microsoft Defender" },
    { L"securityhealthservice.exe", "Windows 보안" }, { L"securityhealthsystray.exe", "Windows 보안" }, { L"smartscreen.exe", "SmartScreen" },
    { L"mssense.exe", "Defender for Endpoint" }, { L"sensecncproxy.exe", "Defender for Endpoint" }, { L"senseir.exe", "Defender for Endpoint" },
    { L"avp.exe", "Kaspersky" }, { L"avpui.exe", "Kaspersky" }, { L"avastsvc.exe", "Avast" },
    { L"avastui.exe", "Avast" }, { L"avgsvc.exe", "AVG" }, { L"avgui.exe", "AVG" }, { L"bdagent.exe", "Bitdefender" }, { L"vsserv.exe", "Bitdefender" },
    { L"bdservicehost.exe", "Bitdefender" }, { L"ekrn.exe", "ESET" }, { L"egui.exe", "ESET" }, { L"mbamservice.exe", "Malwarebytes" },
    { L"mbam.exe", "Malwarebytes" }, { L"mbamtray.exe", "Malwarebytes" }, { L"mcshield.exe", "McAfee" }, { L"mfemms.exe", "McAfee" },
    { L"mfevtps.exe", "McAfee" }, { L"nortonsecurity.exe", "Norton" }, { L"avguard.exe", "Avira" }, { L"sophoshealth.exe", "Sophos" },
    { L"savservice.exe", "Sophos" }, { L"wrsa.exe", "Webroot" }, { L"csfalconservice.exe", "CrowdStrike" },
    { L"sentinelagent.exe", "SentinelOne" }, { L"ntrtscan.exe", "Trend Micro" }, { L"pccntmon.exe", "Trend Micro" },
    { L"v3svc.exe", "AhnLab V3" }, { L"v3lite.exe", "AhnLab V3" }, { L"v3ltray.exe", "AhnLab V3" }, { L"asdsvc.exe", "AhnLab" },
    { L"ayagent.aye", "알약" }, { L"alyac.aye", "알약" },
};

std::wstring FileName(const std::wstring& path) {
    const size_t s = path.find_last_of(L"\\/");
    return s == std::wstring::npos ? path : path.substr(s + 1);
}

bool Exists(const std::wstring& path) { return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES; }

// Folders shared by many programs. Anti-cheat services install themselves here
// (Program Files (x86)\EasyAntiCheat, Common Files\BattlEye, %APPDATA%\EasyAntiCheat logs), so finding
// one there says nothing about this game: the folder walk stops before checking them.
bool SharedFolder(const std::wstring& dir) {
    static const wchar_t* kShared[] = { L"program files", L"program files (x86)", L"program files (arm)", L"common files",
                                        L"programdata", L"windows", L"system32", L"syswow64", L"users", L"appdata",
                                        L"roaming", L"local", L"locallow" };
    const std::wstring n = Lower(FileName(dir));
    if (n.empty() || n.back() == L':') return true;   // drive root
    for (const wchar_t* s : kShared)
        if (n == s) return true;
    return false;
}

std::wstring ImagePath(uint32_t pid) {
    std::wstring out;
    if (HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)) {
        wchar_t buf[MAX_PATH * 2];
        DWORD len = (DWORD)(sizeof(buf) / sizeof(buf[0]));
        if (QueryFullProcessImageNameW(h, 0, buf, &len)) out.assign(buf, len);
        CloseHandle(h);
    }
    return out;
}

} // namespace

GuardResult GuardClassifyName(const std::wstring& exeName) {
    const std::wstring n = Lower(FileName(exeName));
    GuardResult r;
    if (n.empty()) return r;
    for (const wchar_t* s : kSystem)
        if (n == s) { r.level = GuardLevel::Block; r.reason = GuardReason::SystemProcess; r.what = "Windows"; return r; }
    for (const Named& s : kSecurity)
        if (n == s.exe) { r.level = GuardLevel::Block; r.reason = GuardReason::SecurityProduct; r.what = s.what; return r; }
    for (const Named& g : kOnlineGames)
        if (n == g.exe) { r.level = GuardLevel::Block; r.reason = GuardReason::OnlineGame; r.what = g.what; return r; }
    for (const AntiCheat& ac : kAntiCheats)   // the anti-cheat's own service process
        for (const wchar_t* s : ac.services)
            if (s && n == s) { r.level = GuardLevel::Block; r.reason = GuardReason::SecurityProduct; r.what = ac.name; return r; }
    return r;
}

GuardResult GuardClassifyModules(const std::vector<std::wstring>& moduleNames) {
    GuardResult r;
    for (const std::wstring& raw : moduleNames) {
        const std::wstring m = Lower(FileName(raw));
        if (m.empty()) continue;
        for (const AntiCheat& ac : kAntiCheats)
            for (const wchar_t* pat : ac.modules)
                if (Match(m, pat)) {
                    r.level = GuardLevel::Block;
                    r.reason = GuardReason::AntiCheatLoaded;
                    r.what = ac.name;
                    return r;
                }
    }
    return r;
}

GuardResult GuardClassifyFolder(const std::wstring& exePath, const std::vector<std::wstring>& runningIn) {
    GuardResult r;
    const size_t cut = exePath.find_last_of(L"\\/");
    if (exePath.empty() || cut == std::wstring::npos) return r;
    std::vector<std::wstring> running;
    running.reserve(runningIn.size());
    for (const std::wstring& n : runningIn) running.push_back(Lower(FileName(n)));
    std::wstring dir = exePath.substr(0, cut);
    while (!dir.empty() && (dir.back() == L'\\' || dir.back() == L'/')) dir.pop_back();
    for (int up = 0; up < 4 && dir.size() > 3 && !SharedFolder(dir); ++up) {
        for (const AntiCheat& ac : kAntiCheats) {
            bool shipped = false;
            for (const wchar_t* f : ac.files)
                if (f && Exists(dir + L"\\" + f)) { shipped = true; break; }
            if (!shipped) continue;
            bool live = false;
            for (const wchar_t* s : ac.services)
                if (s && std::find(running.begin(), running.end(), std::wstring(s)) != running.end()) { live = true; break; }
            r.what = ac.name;
            r.level = live ? GuardLevel::Block : GuardLevel::Warn;
            r.reason = live ? GuardReason::AntiCheatRunning : GuardReason::AntiCheatInstalled;
            if (live) return r;
        }
        if (r.level != GuardLevel::Allow) return r;
        const size_t s = dir.find_last_of(L"\\/");
        if (s == std::wstring::npos) break;
        dir.resize(s);
    }
    return r;
}

GuardResult GuardCheckBeforeOpen(uint32_t pid, const std::wstring& name, const std::wstring& pathIn) {
    GuardResult r;
    if (pid == GetCurrentProcessId()) {
        r.level = GuardLevel::Block;
        r.reason = GuardReason::Self;
        r.what = "Sieve";
        return r;
    }
    if (pid <= 4) {
        r.level = GuardLevel::Block;
        r.reason = GuardReason::SystemProcess;
        r.what = "Windows";
        return r;
    }
    // The caller's list entry can be stale or incomplete: ask Windows for the real image too.
    const std::wstring path = pathIn.empty() ? ImagePath(pid) : pathIn;
    r = GuardClassifyName(name.empty() ? path : name);
    if (r.Blocked()) return r;
    if (!path.empty() && Lower(FileName(path)) != Lower(FileName(name))) {
        r = GuardClassifyName(path);
        if (r.Blocked()) return r;
    }

    // Windows marks processes whose termination bugchecks the system as critical.
    if (HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)) {
        using IsCriticalFn = BOOL(WINAPI*)(HANDLE, PBOOL);
        static auto fn = (IsCriticalFn)(void*)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsProcessCritical");
        BOOL critical = FALSE;
        const bool isCritical = fn && fn(h, &critical) && critical;
        CloseHandle(h);
        if (isCritical) {
            r.level = GuardLevel::Block;
            r.reason = GuardReason::SystemProcess;
            r.what = "Windows";
            return r;
        }
    }

    std::vector<std::wstring> running;
    for (const ProcessEntry& e : Process::List()) running.push_back(Lower(e.name));
    return GuardClassifyFolder(path, running);
}

GuardResult GuardCheckModules(const Process& p) {
    std::vector<std::wstring> names;
    for (const ModuleInfo& m : p.Modules()) names.push_back(m.name);
    return GuardClassifyModules(names);
}

std::string GuardMessage(const GuardResult& r) {
    switch (r.reason) {
        case GuardReason::AntiCheatLoaded:
        case GuardReason::AntiCheatRunning:
            return Tf("이 게임에서 %s 안티치트가 돌고 있어서 연결하지 않았어요. 계정 제재를 막기 위해서예요.", T(r.what).c_str());
        case GuardReason::AntiCheatInstalled:
            return Tf("이 게임 폴더에 %s가 있어요. 안티치트를 끄고 오프라인으로 켰을 때만 쓰세요. 안티치트가 켜지면 바로 연결을 끊어요.", T(r.what).c_str());
        case GuardReason::OnlineGame:
            return Tf("%s은(는) 온라인 게임이라 Sieve가 연결하지 않아요.", T(r.what).c_str());
        case GuardReason::SystemProcess:
            return T("Windows가 돌아가는 데 꼭 필요한 프로세스라 연결하지 않아요.");
        case GuardReason::SecurityProduct:
            return Tf("%s은(는) 보안 프로그램이라 연결하지 않아요.", T(r.what).c_str());
        case GuardReason::Self:
            return T("Sieve 자신에는 연결할 수 없어요.");
        default:
            return {};
    }
}

std::string GuardTag(const GuardResult& r) {
    switch (r.reason) {
        case GuardReason::AntiCheatLoaded:
        case GuardReason::AntiCheatRunning:
        case GuardReason::AntiCheatInstalled: return T("안티치트");
        case GuardReason::OnlineGame: return T("온라인 게임");
        case GuardReason::SystemProcess: return T("시스템");
        case GuardReason::SecurityProduct: return T("보안");
        case GuardReason::Self: return "Sieve";
        default: return {};
    }
}

} // namespace sieve
