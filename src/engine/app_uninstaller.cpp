#include "sysclean/app_uninstaller.hpp"
#include "engine/scanners.hpp"
#include "engine/win_utils.hpp"
#include "sysclean/dup_finder.hpp"

#include <windows.h>
#include <knownfolders.h>
#include <objbase.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <tlhelp32.h>

#include <algorithm>
#include <chrono>
#include <cwctype>
#include <fstream>
#include <regex>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace sysclean {

using namespace util;

namespace {

bool IsVersionLikeDirName(const std::wstring& name) {
    if (name.empty()) return false;
    std::wstring low = ToLower(name);
    if (StartsWithI(low, L"app-") && low.size() > 4 && std::iswdigit(low[4])) return true;
    if (low[0] == L'v' && low.size() >= 3 && std::iswdigit(low[1]) && low.find(L'.') != std::wstring::npos) return true;
    if (std::iswdigit(low[0]) && low.find(L'.') != std::wstring::npos) return true;
    return false;
}

bool PathEqualsAny(const std::wstring& canonTarget, const std::vector<std::wstring>& forbidden) {
    for (const auto& f : forbidden) {
        if (!f.empty() && canonTarget == CanonicalKey(f)) return true;
    }
    return false;
}

bool IsSystemFrameworkMsix(const std::wstring& pkgName) {
    static const wchar_t* kSkipPrefixes[] = {
        L"Microsoft.Windows.",
        L"Microsoft.UI.",
        L"Microsoft.VCLibs.",
        L"Microsoft.NET.Native.",
        L"Microsoft.Services.Store.",
        L"Microsoft.ApplicationCompatibilityEnhancements",
        L"Microsoft.SecHealthUI",
        L"Microsoft.DesktopAppInstaller",
        L"Microsoft.DirectX",
        L"Microsoft.WindowsAppRuntime",
        L"Microsoft.WinJS",
        L"Microsoft.WebpImageExtension",
        L"Microsoft.HEIFImageExtension",
        L"Microsoft.VP9VideoExtensions",
        L"Microsoft.AV1VideoExtension",
        L"Microsoft.HEVCVideoExtension",
        L"Microsoft.RawImageExtension",
        L"Microsoft.MPEG2VideoExtension",
        L"Windows.CBSPreview",
        L"Windows.PrintDialog",
        L"Windows.ImmersiveControlPanel"
    };
    for (const wchar_t* p : kSkipPrefixes) {
        if (StartsWithI(pkgName, p)) return true;
    }
    return false;
}

struct ParsedMsixName {
    std::wstring name;
    std::wstring version;
    std::wstring arch;
    std::wstring pubId;
    bool valid = false;
};

ParsedMsixName ParseMsixFullName(const std::wstring& fullName) {
    ParsedMsixName out;
    // Format: Name_Version_Arch_ResourceId_PublisherId
    size_t lastUs = fullName.rfind(L"__");
    if (lastUs != std::wstring::npos) {
        out.pubId = fullName.substr(lastUs + 2);
        std::wstring left = fullName.substr(0, lastUs);
        size_t p2 = left.rfind(L'_');
        if (p2 == std::wstring::npos) return out;
        out.arch = left.substr(p2 + 1);
        std::wstring left2 = left.substr(0, p2);
        size_t p1 = left2.rfind(L'_');
        if (p1 == std::wstring::npos) return out;
        out.version = left2.substr(p1 + 1);
        out.name = left2.substr(0, p1);
        out.valid = !out.name.empty() && !out.version.empty();
        return out;
    }
    // Fallback with single underscores
    std::vector<std::wstring> parts;
    size_t start = 0;
    while (start <= fullName.size()) {
        size_t us = fullName.find(L'_', start);
        parts.push_back(us == std::wstring::npos ? fullName.substr(start) : fullName.substr(start, us - start));
        if (us == std::wstring::npos) break;
        start = us + 1;
    }
    if (parts.size() >= 4) {
        out.name = parts[0];
        out.version = parts[1];
        out.arch = parts[2];
        out.pubId = parts.back();
        out.valid = !out.name.empty() && !out.version.empty();
    }
    return out;
}

std::wstring StripEmbeddedVersionSuffix(const std::wstring& name) {
    for (size_t i = 0; i < name.size(); ++i) {
        if (name[i] != L'.') continue;
        size_t j = i + 1;
        if (j < name.size() && (name[j] == L'v' || name[j] == L'V')) ++j;
        if (j >= name.size() || !std::iswdigit(name[j])) continue;
        bool ok = true;
        for (size_t k = j; k < name.size(); ++k) {
            wchar_t c = name[k];
            if (!(std::iswdigit(c) || c == L'.' || c == L'-')) { ok = false; break; }
        }
        if (ok) return name.substr(0, i);
    }
    return name;
}

std::wstring StripArchSuffixes(std::wstring low, std::wstring* outArch) {
    std::wstring arch;
    if (low.find(L"arm64") != std::wstring::npos) arch = L"_arm64";
    else if (low.find(L"x64") != std::wstring::npos || low.find(L"64-bit") != std::wstring::npos) arch = L"_x64";
    else if (low.find(L"x86") != std::wstring::npos || low.find(L"32-bit") != std::wstring::npos) arch = L"_x86";
    for (const wchar_t* suf : {L" (x64)", L" (x86)", L" (arm64)", L" x64", L" x86", L" (64-bit)", L" (32-bit)"}) {
        size_t p = low.find(suf);
        if (p != std::wstring::npos) low.erase(p, wcslen(suf));
    }
    if (outArch) *outArch = arch;
    return low;
}

std::wstring StripTrailingVersionTokens(std::wstring low) {
    low = Trim(low);
    while (!low.empty()) {
        size_t sp = low.rfind(L' ');
        if (sp == std::wstring::npos) break;
        std::wstring tail = low.substr(sp + 1);
        bool verLike = IsVersionLikeDirName(tail) ||
                       (!tail.empty() && std::all_of(tail.begin(), tail.end(), [](wchar_t c) { return std::iswdigit(c) || c == L'.'; })) ||
                       tail == L"-";
        if (verLike) low = Trim(low.substr(0, sp));
        else break;
    }
    return low;
}

std::wstring ComputeAppFamilyKey(const InstalledAppInfo& app) {
    if (app.source == AppSourceKind::MsixAppx) {
        auto parsed = ParseMsixFullName(app.packageId);
        std::wstring base = StripEmbeddedVersionSuffix(parsed.valid ? parsed.name : app.packageId);
        return L"msix:" + NormalizeAppToken(base) + L"_" + ToLower(parsed.arch);
    }
    if (app.source == AppSourceKind::CliPackage) {
        return L"cli:" + ToLower(Trim(app.packageId));
    }
    if (app.packageId == L"codex-command-runner") {
        return L"runner:codex-command-runner";
    }
    std::wstring low = ToLower(Trim(app.displayName));
    size_t orphanTag = low.find(L"(旧版残留)");
    if (orphanTag != std::wstring::npos) low.erase(orphanTag, wcslen(L"(旧版残留)"));
    std::wstring arch;
    low = StripArchSuffixes(low, &arch);
    low = StripTrailingVersionTokens(low);
    std::wstring tok = NormalizeAppToken(low);
    if (tok.empty()) tok = ToLower(app.displayName);
    return L"win32:" + tok + arch;
}

std::wstring ComputeGroupTitle(const std::wstring& displayName) {
    std::wstring s = displayName;
    size_t t = s.find(L"(旧版残留)");
    if (t != std::wstring::npos) s.erase(t, wcslen(L"(旧版残留)"));
    s = Trim(s);
    std::wstring archSuffix;
    for (const wchar_t* suf : {L"(x64)", L"(x86)", L"(arm64)", L"(64-bit)", L"(32-bit)"}) {
        if (EndsWithI(s, suf)) {
            archSuffix = suf;
            s = Trim(s.substr(0, s.size() - wcslen(suf)));
            break;
        }
    }
    s = StripTrailingVersionTokens(s);
    if (!archSuffix.empty()) s += L" " + archSuffix;
    return s.empty() ? displayName : s;
}

std::wstring NormalizeMsiUninstallCommand(const std::wstring& cmd, bool& outIsMsi) {
    outIsMsi = false;
    if (cmd.empty()) return cmd;
    std::wstring low = ToLower(cmd);
    if (low.find(L"msiexec") == std::wstring::npos) return cmd;
    outIsMsi = true;
    if (low.find(L"/x") != std::wstring::npos || low.find(L"-x") != std::wstring::npos) {
        return cmd;
    }
    std::wstring fixed = cmd;
    size_t pos = low.find(L"/i{");
    if (pos == std::wstring::npos) pos = low.find(L"/i {");
    if (pos != std::wstring::npos) {
        fixed[pos + 1] = L'X';
        return fixed;
    }
    pos = low.find(L"-i{");
    if (pos != std::wstring::npos) {
        fixed[pos + 1] = L'X';
    }
    return fixed;
}

std::wstring StripIconIndex(std::wstring val) {
    val = Trim(val);
    size_t comma = val.rfind(L',');
    if (comma != std::wstring::npos && comma + 1 < val.size()) {
        bool allDigits = true;
        for (size_t i = comma + 1; i < val.size(); ++i) {
            if (!std::iswdigit(val[i]) && val[i] != L'-') { allDigits = false; break; }
        }
        if (allDigits) val = val.substr(0, comma);
    }
    return StripQuotes(Trim(val));
}

bool CheckUninstallerBinaryMissing(const std::wstring& cmd, bool isMsi, AppSourceKind source) {
    if (source == AppSourceKind::MsixAppx || source == AppSourceKind::CliPackage) return false;
    if (cmd.empty()) return true;
    if (isMsi) return false;
    std::wstring exe = ExtractExecutableFromCommand(cmd);
    if (exe.empty()) return false; // System host like rundll32/cmd/powershell
    if (!IsFixedLocalPath(exe)) return false;
    return !PathExistsWithWow64Check(exe);
}

bool CheckAppStillPresent(const InstalledAppInfo& app) {
    if (app.source == AppSourceKind::MsixAppx) {
        if (!app.installLocation.empty() && IsDirectoryRaw(app.installLocation)) return true;
        HKEY root = nullptr;
        std::wstring sub;
        if (!app.regPath.empty() && ParseRegistryPath(app.regPath, root, sub)) {
            HKeyGuard h;
            if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ, &h) == ERROR_SUCCESS) return true;
        }
        return false;
    }
    if (!app.regPath.empty()) {
        HKEY root = nullptr;
        std::wstring sub;
        if (ParseRegistryPath(app.regPath, root, sub)) {
            REGSAM wow = app.isWow32 ? KEY_WOW64_32KEY : KEY_WOW64_64KEY;
            HKeyGuard h;
            if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | wow, &h) == ERROR_SUCCESS) return true;
        }
    }
    if (!app.installLocation.empty() && PathExistsRaw(app.installLocation)) {
        return true;
    }
    return false;
}

void ClearReadOnlyAttributesRecursive(const std::wstring& path, const std::atomic<bool>& cancelFlag, int depth = 0) {
    if (depth > 20 || cancelFlag.load(std::memory_order_relaxed)) return;
    std::wstring lp = ToLongPath(path);
    DWORD attrs = GetFileAttributesW(lp.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return;
    if (attrs & FILE_ATTRIBUTE_READONLY) {
        SetFileAttributesW(lp.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
    }
    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY) || IsReparsePoint(attrs)) return;

    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileW(JoinPath(lp, L"*").c_str(), &wfd));
    if (!fg.valid()) return;
    do {
        const wchar_t* n = wfd.cFileName;
        if (n[0] == L'.' && (n[1] == L'\0' || (n[1] == L'.' && n[2] == L'\0'))) continue;
        std::wstring child = JoinPath(path, n);
        if (IsReparsePoint(wfd.dwFileAttributes)) continue;
        if (wfd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) {
            SetFileAttributesW(ToLongPath(child).c_str(), wfd.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY);
        }
        if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            ClearReadOnlyAttributesRecursive(child, cancelFlag, depth + 1);
        }
    } while (FindNextFileW(fg, &wfd));
}

bool IsCriticalProcessName(const std::wstring& exePath) {
    std::wstring exe = ToLower(GetFileName(exePath));
    static const std::unordered_set<std::wstring> kCritical = {
        L"csrss.exe", L"smss.exe", L"lsass.exe", L"services.exe",
        L"wininit.exe", L"winlogon.exe", L"svchost.exe", L"dwm.exe",
        L"explorer.exe", L"system", L"fontdrvhost.exe", L"sihost.exe"
    };
    return kCritical.count(exe) > 0;
}

size_t TerminateProcessesFromTarget(const std::wstring& targetPath, bool isSingleFile) {
    if (targetPath.empty()) return 0;
    std::wstring targetKey = CanonicalKey(targetPath);
    if (!isSingleFile && !targetKey.empty() && targetKey.back() != L'\\') {
        targetKey.push_back(L'\\');
    }

    size_t killed = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    DWORD myPid = GetCurrentProcessId();
    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID <= 4 || pe.th32ProcessID == myPid) continue;
            HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
            if (!hProc) continue;
            wchar_t imgBuf[MAX_PATH] = {};
            DWORD imgLen = MAX_PATH;
            if (QueryFullProcessImageNameW(hProc, 0, imgBuf, &imgLen)) {
                std::wstring img(imgBuf, imgLen);
                std::wstring imgKey = CanonicalKey(img);
                bool matches = isSingleFile ? (imgKey == targetKey) : StartsWithI(imgKey, targetKey);
                if (matches && !IsCriticalProcessName(img)) {
                    if (TerminateProcess(hProc, 1)) {
                        WaitForSingleObject(hProc, 1500);
                        ++killed;
                    }
                }
            }
            CloseHandle(hProc);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);

    // Also inspect via Restart Manager for DLLs/files held open by other apps
    std::wstring rmErr;
    auto locks = InspectLockingProcesses(targetPath, rmErr);
    for (const auto& lp : locks) {
        if (lp.canTerminate) {
            std::wstring terr;
            if (TerminateLockingProcess(lp.pid, terr)) ++killed;
        }
    }
    return killed;
}

void RemoveMatchingShortcutsInDir(
    const std::wstring& dirPath,
    const std::wstring& targetPrefixKey,
    bool isSingleFile,
    int depth,
    size_t& outRemoved) {
    if (dirPath.empty() || depth > 4 || !IsDirectoryRaw(dirPath)) return;
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileW(JoinPath(dirPath, L"*").c_str(), &wfd));
    if (!fg.valid()) return;

    do {
        const wchar_t* n = wfd.cFileName;
        if (n[0] == L'.' && (n[1] == L'\0' || (n[1] == L'.' && n[2] == L'\0'))) continue;
        if (IsReparsePoint(wfd.dwFileAttributes)) continue;
        std::wstring full = JoinPath(dirPath, n);
        if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            RemoveMatchingShortcutsInDir(full, targetPrefixKey, isSingleFile, depth + 1, outRemoved);
            continue;
        }
        if (!EqualsI(GetExtensionLower(full), L".lnk")) continue;

        IShellLinkW* psl = nullptr;
        if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER,
                                       IID_IShellLinkW, reinterpret_cast<void**>(&psl))) && psl) {
            IPersistFile* ppf = nullptr;
            if (SUCCEEDED(psl->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&ppf))) && ppf) {
                if (SUCCEEDED(ppf->Load(full.c_str(), STGM_READ))) {
                    wchar_t tgt[MAX_PATH] = {};
                    if (SUCCEEDED(psl->GetPath(tgt, MAX_PATH, nullptr, SLGP_RAWPATH)) && tgt[0] != L'\0') {
                        std::wstring tk = CanonicalKey(ExpandEnv(tgt));
                        bool hit = isSingleFile ? (tk == targetPrefixKey) : StartsWithI(tk, targetPrefixKey);
                        if (hit) {
                            ppf->Release();
                            psl->Release();
                            if (DeleteFileW(ToLongPath(full).c_str())) ++outRemoved;
                            continue;
                        }
                    }
                }
                ppf->Release();
            }
            psl->Release();
        }
    } while (FindNextFileW(fg, &wfd));
}

void ScheduleDeleteRemainingOnReboot(const std::wstring& dirPath, const std::atomic<bool>& cancelFlag, bool& outScheduled, int depth = 0) {
    if (depth > 16 || cancelFlag.load(std::memory_order_relaxed)) return;
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileW(JoinPath(ToLongPath(dirPath), L"*").c_str(), &wfd));
    if (!fg.valid()) return;
    do {
        const wchar_t* n = wfd.cFileName;
        if (n[0] == L'.' && (n[1] == L'\0' || (n[1] == L'.' && n[2] == L'\0'))) continue;
        std::wstring full = JoinPath(dirPath, n);
        if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!IsReparsePoint(wfd.dwFileAttributes)) {
                ScheduleDeleteRemainingOnReboot(full, cancelFlag, outScheduled, depth + 1);
            }
        }
        if (MoveFileExW(full.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
            outScheduled = true;
        }
    } while (FindNextFileW(fg, &wfd));
    if (MoveFileExW(dirPath.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
        outScheduled = true;
    }
}

void CollectWin32AppsFromHive(
    HKEY root,
    bool isMachine,
    bool isWow32,
    const std::atomic<bool>& cancelFlag,
    std::unordered_set<std::wstring>& claimedLocations,
    std::vector<InstalledAppInfo>& out,
    const std::wstring& baseKey = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall") {
    REGSAM wow = isWow32 ? KEY_WOW64_32KEY : KEY_WOW64_64KEY;
    HKeyGuard hBase;
    if (RegOpenKeyExW(root, baseKey.c_str(), 0, KEY_READ | wow, &hBase) != ERROR_SUCCESS) return;

    wchar_t subName[256] = {};
    for (DWORD i = 0; i < 4096 && !cancelFlag.load(std::memory_order_relaxed); ++i) {
        DWORD len = 256;
        if (RegEnumKeyExW(hBase, i, subName, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        std::wstring keyName(subName, len);
        std::wstring fullSub = baseKey + L"\\" + keyName;

        DWORD sysComp = 0;
        if (ReadRegDword(root, fullSub, L"SystemComponent", wow, sysComp) && sysComp == 1) continue;

        std::wstring displayName;
        if (!ReadRegString(root, fullSub, L"DisplayName", wow, displayName) || displayName.empty()) continue;

        InstalledAppInfo info;
        info.source = AppSourceKind::Win32Msi;
        info.isMachineScope = isMachine;
        info.isWow32 = isWow32;
        info.displayName = Trim(displayName);
        info.packageId = keyName;
        info.regPath = (isMachine ? L"HKLM\\" : L"HKCU\\") + fullSub;
        info.uniqueId = std::wstring(isMachine ? L"HKLM:" : L"HKCU:") + (isWow32 ? L"32:" : L"64:") + ToLower(keyName);

        std::wstring rawUninst;
        ReadRegString(root, fullSub, L"UninstallString", wow, rawUninst);
        if (Trim(rawUninst).empty()) {
            ReadRegString(root, fullSub, L"QuietUninstallString", wow, rawUninst);
        }
        rawUninst = ExpandEnv(Trim(rawUninst));
        info.uninstallCommand = NormalizeMsiUninstallCommand(rawUninst, info.isMsi);
        info.uninstallerMissing = CheckUninstallerBinaryMissing(info.uninstallCommand, info.isMsi, info.source);

        ReadRegString(root, fullSub, L"Publisher", wow, info.publisher);
        ReadRegString(root, fullSub, L"DisplayVersion", wow, info.displayVersion);
        ReadRegString(root, fullSub, L"InstallDate", wow, info.installDate);

        std::wstring loc;
        ReadRegString(root, fullSub, L"InstallLocation", wow, loc);
        loc = TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(loc))));
        if (loc.empty() || !IsDirectoryRaw(loc)) {
            std::wstring exe = ExtractExecutableFromCommand(info.uninstallCommand);
            if (!exe.empty() && IsFixedLocalPath(exe)) {
                std::wstring parent = GetParentDir(exe);
                if (IsSafeDedicatedAppDir(parent) && IsDirectoryRaw(parent)) loc = parent;
            }
        }
        if (loc.empty() || !IsDirectoryRaw(loc)) {
            std::wstring icon;
            if (ReadRegString(root, fullSub, L"DisplayIcon", wow, icon) && !icon.empty()) {
                std::wstring iconPath = ExpandEnv(StripIconIndex(icon));
                if (IsFixedLocalPath(iconPath)) {
                    std::wstring parent = GetParentDir(iconPath);
                    if (IsSafeDedicatedAppDir(parent) && IsDirectoryRaw(parent)) loc = parent;
                }
            }
        }
        info.installLocation = loc;
        if (!loc.empty()) claimedLocations.insert(CanonicalKey(loc));

        DWORD estKb = 0;
        if (ReadRegDword(root, fullSub, L"EstimatedSize", wow, estKb) && estKb > 0) {
            info.estimatedBytes = static_cast<uint64_t>(estKb) * 1024ULL;
        } else if (!loc.empty() && IsDirectoryRaw(loc) && IsSafeDedicatedAppDir(loc)) {
            TreeStats st = MeasureDirectoryTree(loc, cancelFlag, 4, 2500);
            info.estimatedBytes = st.totalBytes;
        }

        out.push_back(std::move(info));
    }
}

void DiscoverSiblingOrphanVersions(
    const std::unordered_set<std::wstring>& claimedLocations,
    const std::atomic<bool>& cancelFlag,
    std::vector<InstalledAppInfo>& apps) {
    std::unordered_set<std::wstring> scannedParents;
    std::vector<InstalledAppInfo> orphans;

    for (const auto& app : apps) {
        if (cancelFlag.load(std::memory_order_relaxed)) break;
        if (app.source != AppSourceKind::Win32Msi || app.installLocation.empty()) continue;
        std::wstring leaf = GetFileName(app.installLocation);
        if (!IsVersionLikeDirName(leaf)) continue;
        std::wstring parent = GetParentDir(app.installLocation);
        if (parent.empty() || !IsSafeDedicatedAppDir(parent) || !IsDirectoryRaw(parent)) continue;
        if (!scannedParents.insert(CanonicalKey(parent)).second) continue;

        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileW(JoinPath(parent, L"*").c_str(), &wfd));
        if (!fg.valid()) continue;
        do {
            if (!(wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            if (IsReparsePoint(wfd.dwFileAttributes)) continue;
            std::wstring sub = wfd.cFileName;
            if (sub[0] == L'.' && (sub[1] == L'\0' || (sub[1] == L'.' && sub[2] == L'\0'))) continue;
            if (!IsVersionLikeDirName(sub)) continue;
            std::wstring full = JoinPath(parent, sub);
            if (claimedLocations.count(CanonicalKey(full)) > 0) continue;

            InstalledAppInfo o;
            o.source = AppSourceKind::OrphanVersion;
            o.displayName = app.displayName + L" (旧版残留)";
            o.packageId = app.packageId + L":" + sub;
            o.publisher = app.publisher;
            o.displayVersion = sub;
            o.installLocation = full;
            o.isMachineScope = app.isMachineScope;
            o.uniqueId = L"ORPHAN:" + CanonicalKey(full);

            for (const wchar_t* uName : {L"Uninstall.exe", L"unins000.exe", L"uninstall.exe"}) {
                std::wstring cand = JoinPath(full, uName);
                if (PathExistsRaw(cand)) {
                    o.uninstallCommand = L"\"" + cand + L"\"";
                    break;
                }
            }
            o.uninstallerMissing = o.uninstallCommand.empty();
            TreeStats st = MeasureDirectoryTree(full, cancelFlag, 4, 2500);
            o.estimatedBytes = st.totalBytes;
            orphans.push_back(std::move(o));
        } while (FindNextFileW(fg, &wfd));
    }
    for (auto& o : orphans) apps.push_back(std::move(o));
}

void CollectMsixApps(const std::atomic<bool>& cancelFlag, std::vector<InstalledAppInfo>& out) {
    std::unordered_set<std::wstring> seenFull;
    std::wstring localPkgsRoot = JoinPath(GetKnownFolder(FOLDERID_LocalAppData), L"Packages");

    auto tryAddPackage = [&](const std::wstring& fullName, const std::wstring& regDisplayName,
                             const std::wstring& rootFolder, const std::wstring& regPath, bool isMachine) {
        if (fullName.empty() || !seenFull.insert(ToLower(fullName)).second) return;
        auto parsed = ParseMsixFullName(fullName);
        if (!parsed.valid || IsSystemFrameworkMsix(parsed.name)) return;
        {
            std::wstring lowFull = ToLower(fullName);
            if (lowFull.find(L"_neutral_~_") != std::wstring::npos ||
                lowFull.find(L"_neutral_split.") != std::wstring::npos ||
                EndsWithI(lowFull, L"_cw5n1h2txyewy") ||
                StartsWithI(parsed.name, L"Microsoft.Ink.Handwriting.")) {
                return;
            }
        }

        InstalledAppInfo info;
        info.source = AppSourceKind::MsixAppx;
        info.uniqueId = L"MSIX:" + ToLower(fullName);
        info.packageId = fullName;
        info.displayVersion = parsed.version;
        info.isMachineScope = isMachine;
        info.regPath = regPath;
        info.installLocation = rootFolder.empty()
                                   ? JoinPath(GetEnvVar(L"ProgramFiles") + L"\\WindowsApps", fullName)
                                   : TrimTrailingSlash(NormalizeSlashes(rootFolder));
        {
            std::wstring canonLoc = CanonicalKey(info.installLocation);
            std::wstring winCanon = CanonicalKey(GetWindowsDir()) + L"\\";
            if (EndsWithI(info.installLocation, L"\\AppxMetadata") || StartsWithI(canonLoc, winCanon)) return;
        }
        info.uninstallCommand = L"powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command \"Remove-AppxPackage -Package '" + fullName + L"'\"";

        std::wstring cleanDisp = Trim(regDisplayName);
        if (cleanDisp.empty() || cleanDisp.front() == L'@' || StartsWithI(cleanDisp, L"ms-resource:")) {
            info.displayName = parsed.name;
        } else if (ToLower(cleanDisp).find(ToLower(parsed.name)) == std::wstring::npos &&
                   ToLower(parsed.name).find(ToLower(cleanDisp)) == std::wstring::npos) {
            info.displayName = cleanDisp + L" (" + parsed.name + L")";
        } else {
            info.displayName = cleanDisp;
        }

        size_t dot = parsed.name.find(L'.');
        info.publisher = (dot != std::wstring::npos) ? parsed.name.substr(0, dot) : L"Store / MSIX";

        if (!parsed.pubId.empty() && !localPkgsRoot.empty()) {
            std::wstring dataDir = JoinPath(localPkgsRoot, parsed.name + L"_" + parsed.pubId);
            if (IsDirectoryRaw(dataDir)) {
                info.extraPaths.push_back(dataDir);
                TreeStats st = MeasureDirectoryTree(dataDir, cancelFlag, 4, 1500);
                info.estimatedBytes = st.totalBytes;
            }
        }
        if (info.estimatedBytes == 0 && !info.installLocation.empty() && IsDirectoryRaw(info.installLocation)) {
            TreeStats st = MeasureDirectoryTree(info.installLocation, cancelFlag, 3, 1000);
            info.estimatedBytes = st.totalBytes;
        }
        out.push_back(std::move(info));
    };

    // 1. HKCU AppModel Repository Packages
    const std::wstring hkcuPkgBase = L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages";
    {
        HKeyGuard hKey;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, hkcuPkgBase.c_str(), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            wchar_t sub[512] = {};
            for (DWORD i = 0; i < 4096 && !cancelFlag.load(std::memory_order_relaxed); ++i) {
                DWORD len = 512;
                if (RegEnumKeyExW(hKey, i, sub, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                std::wstring fullName(sub, len);
                std::wstring subPath = hkcuPkgBase + L"\\" + fullName;
                DWORD nonRem = 0;
                if (ReadRegDword(HKEY_CURRENT_USER, subPath, L"NonRemovable", 0, nonRem) && nonRem == 1) continue;
                std::wstring disp, rootDir;
                ReadRegString(HKEY_CURRENT_USER, subPath, L"DisplayName", 0, disp);
                ReadRegString(HKEY_CURRENT_USER, subPath, L"PackageRootFolder", 0, rootDir);
                tryAddPackage(fullName, disp, rootDir, L"", false);
            }
        }
    }

    // 2. HKLM AllUserStore Applications
    const std::wstring hklmPkgBase = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\Applications";
    {
        HKeyGuard hKey;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, hklmPkgBase.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS) {
            wchar_t sub[512] = {};
            for (DWORD i = 0; i < 4096 && !cancelFlag.load(std::memory_order_relaxed); ++i) {
                DWORD len = 512;
                if (RegEnumKeyExW(hKey, i, sub, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                std::wstring fullName(sub, len);
                std::wstring subPath = hklmPkgBase + L"\\" + fullName;
                std::wstring pathVal;
                ReadRegString(HKEY_LOCAL_MACHINE, subPath, L"Path", KEY_WOW64_64KEY, pathVal);
                std::wstring rootDir;
                if (!pathVal.empty()) rootDir = GetParentDir(pathVal);
                tryAddPackage(fullName, L"", rootDir, L"", true);
            }
        }
    }

    // 3. Direct WindowsApps directory enumeration (catches staged/old side-by-side versions when readable)
    std::wstring winApps = JoinPath(GetEnvVar(L"ProgramFiles"), L"WindowsApps");
    if (!winApps.empty() && IsDirectoryRaw(winApps)) {
        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileW(JoinPath(winApps, L"*").c_str(), &wfd));
        if (fg.valid()) {
            do {
                if (cancelFlag.load(std::memory_order_relaxed)) break;
                if (!(wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                std::wstring name = wfd.cFileName;
                if (name[0] == L'.') continue;
                if (name.find(L"__") == std::wstring::npos) continue;
                tryAddPackage(name, L"", JoinPath(winApps, name), L"", true);
            } while (FindNextFileW(fg, &wfd));
        }
    }
}

std::string ExtractJsonStringField(const std::string& json, const char* fieldName) {
    std::string pattern = std::string("\"") + fieldName + "\"\\s*:\\s*\"([^\"]+)\"";
    std::regex re(pattern);
    std::smatch m;
    if (std::regex_search(json, m, re) && m.size() >= 2) {
        return m[1].str();
    }
    return {};
}

std::vector<std::wstring> ExtractNpmBinNames(const std::string& json, const std::wstring& fallbackName) {
    std::vector<std::wstring> bins;
    // Object form: "bin": { "codex": "bin/codex.js" }
    std::regex objRe("\"bin\"\\s*:\\s*\\{([^}]*)\\}");
    std::smatch om;
    if (std::regex_search(json, om, objRe) && om.size() >= 2) {
        std::string inner = om[1].str();
        std::regex kvRe("\"([^\"]+)\"\\s*:");
        auto begin = std::sregex_iterator(inner.begin(), inner.end(), kvRe);
        auto end = std::sregex_iterator();
        for (auto it = begin; it != end; ++it) {
            bins.push_back(Utf8ToWide((*it)[1].str()));
        }
    } else {
        std::string single = ExtractJsonStringField(json, "bin");
        if (!single.empty() && !fallbackName.empty()) {
            size_t slash = fallbackName.rfind(L'/');
            bins.push_back(slash == std::wstring::npos ? fallbackName : fallbackName.substr(slash + 1));
        }
    }
    return bins;
}

void CollectNpmAndCodexCli(const std::atomic<bool>& cancelFlag, std::vector<InstalledAppInfo>& out) {
    std::wstring roaming = GetKnownFolder(FOLDERID_RoamingAppData);
    std::wstring npmRoot = JoinPath(roaming, L"npm");
    std::wstring nodeMods = JoinPath(npmRoot, L"node_modules");

    auto addNpmPackageDir = [&](const std::wstring& pkgDir) {
        std::wstring pjPath = JoinPath(pkgDir, L"package.json");
        if (!PathExistsRaw(pjPath)) return;
        std::ifstream ifs(pjPath.c_str(), std::ios::binary);
        if (!ifs) return;
        std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        std::string nameUtf8 = ExtractJsonStringField(content, "name");
        std::string verUtf8 = ExtractJsonStringField(content, "version");
        if (nameUtf8.empty() || nameUtf8 == "npm") return;

        InstalledAppInfo info;
        info.source = AppSourceKind::CliPackage;
        info.displayName = Utf8ToWide(nameUtf8);
        info.packageId = info.displayName;
        info.displayVersion = Utf8ToWide(verUtf8);
        info.publisher = L"npm global";
        info.installLocation = pkgDir;
        info.uniqueId = L"NPM:" + ToLower(info.displayName);
        info.uninstallCommand = L"cmd.exe /c npm uninstall -g \"" + info.displayName + L"\"";

        auto bins = ExtractNpmBinNames(content, info.displayName);
        for (const auto& b : bins) {
            for (const wchar_t* ext : {L"", L".cmd", L".ps1", L".exe"}) {
                std::wstring shim = JoinPath(npmRoot, b + ext);
                if (PathExistsRaw(shim)) info.extraPaths.push_back(shim);
            }
        }
        TreeStats st = MeasureDirectoryTree(pkgDir, cancelFlag, 4, 2500);
        info.estimatedBytes = st.totalBytes;
        out.push_back(std::move(info));
    };

    if (IsDirectoryRaw(nodeMods)) {
        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileW(JoinPath(nodeMods, L"*").c_str(), &wfd));
        if (fg.valid()) {
            do {
                if (cancelFlag.load(std::memory_order_relaxed)) break;
                if (!(wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                std::wstring name = wfd.cFileName;
                if (name[0] == L'.') continue;
                std::wstring full = JoinPath(nodeMods, name);
                if (name[0] == L'@') {
                    WIN32_FIND_DATAW sub = {};
                    FindGuard sfg(FindFirstFileW(JoinPath(full, L"*").c_str(), &sub));
                    if (sfg.valid()) {
                        do {
                            if (!(sub.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                            std::wstring sname = sub.cFileName;
                            if (sname[0] == L'.') continue;
                            addNpmPackageDir(JoinPath(full, sname));
                        } while (FindNextFileW(sfg, &sub));
                    }
                } else {
                    addNpmPackageDir(full);
                }
            } while (FindNextFileW(fg, &wfd));
        }
    }

    // Collect accumulated versioned Codex sandbox runner binaries
    std::wstring userProfile = GetEnvVar(L"USERPROFILE");
    std::wstring sandboxBin = JoinPath(userProfile, L".codex\\.sandbox-bin");
    if (!userProfile.empty() && IsDirectoryRaw(sandboxBin)) {
        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileW(JoinPath(sandboxBin, L"codex-command-runner-*.exe").c_str(), &wfd));
        if (fg.valid()) {
            do {
                if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                std::wstring fname = wfd.cFileName;
                std::wstring ver = fname;
                const std::wstring prefix = L"codex-command-runner-";
                if (StartsWithI(ver, prefix)) ver = ver.substr(prefix.size());
                if (EndsWithI(ver, L".exe")) ver = ver.substr(0, ver.size() - 4);

                InstalledAppInfo info;
                info.source = AppSourceKind::OrphanVersion;
                info.isSingleFileTarget = true;
                info.displayName = L"Codex Sandbox Runner";
                info.packageId = L"codex-command-runner";
                info.publisher = L"OpenAI Codex CLI";
                info.displayVersion = ver;
                info.installLocation = JoinPath(sandboxBin, fname);
                info.uniqueId = L"CODEXBIN:" + CanonicalKey(info.installLocation);
                info.estimatedBytes = CombineFileSize(wfd.nFileSizeHigh, wfd.nFileSizeLow);
                info.uninstallerMissing = true;
                out.push_back(std::move(info));
            } while (FindNextFileW(fg, &wfd));
        }
    }
}

} // namespace

// ---------- Public API ----------

int CompareVersionStrings(const std::wstring& a, const std::wstring& b) {
    auto parse = [](const std::wstring& v, std::vector<unsigned long long>& nums, bool& pre) {
        pre = false;
        size_t i = 0;
        while (i < v.size()) {
            if (v[i] == L'-' || v[i] == L'+') { pre = (v[i] == L'-'); break; }
            if (std::iswdigit(v[i])) {
                unsigned long long n = 0;
                while (i < v.size() && std::iswdigit(v[i])) { n = n * 10 + static_cast<unsigned>(v[i] - L'0'); ++i; }
                nums.push_back(n);
            } else {
                ++i;
            }
        }
    };
    std::vector<unsigned long long> na, nb;
    bool pa = false, pb = false;
    parse(a, na, pa);
    parse(b, nb, pb);
    size_t n = std::max(na.size(), nb.size());
    for (size_t i = 0; i < n; ++i) {
        unsigned long long x = i < na.size() ? na[i] : 0;
        unsigned long long y = i < nb.size() ? nb[i] : 0;
        if (x != y) return x > y ? 1 : -1;
    }
    if (pa != pb) return pa ? -1 : 1;
    return 0;
}

bool IsSafeDedicatedAppDir(const std::wstring& path) {
    std::wstring clean = TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(path))));
    if (clean.empty() || !IsFixedLocalPath(clean)) return false;

    DWORD attrs = GetFileAttributesW(ToLongPath(clean).c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && IsReparsePoint(attrs)) return false;

    // Must not be a drive root (e.g. "C:") or shallow top-level dir like "C:\Users"
    std::wstring canon = CanonicalKey(clean);
    if (canon.size() <= 3) return false;

    std::wstring winDir = GetWindowsDir();
    if (!winDir.empty()) {
        std::wstring winCanon = CanonicalKey(winDir);
        if (canon == winCanon || StartsWithI(canon, winCanon + L"\\")) return false;
    }

    std::wstring pf = GetEnvVar(L"ProgramFiles");
    std::wstring pf86 = GetEnvVar(L"ProgramFiles(x86)");
    std::wstring pd = GetKnownFolder(FOLDERID_ProgramData);
    std::wstring userProf = GetEnvVar(L"USERPROFILE");
    std::wstring localApp = GetKnownFolder(FOLDERID_LocalAppData);
    std::wstring roaming = GetKnownFolder(FOLDERID_RoamingAppData);
    std::wstring npmRoot = roaming.empty() ? L"" : JoinPath(roaming, L"npm");
    std::wstring nodeMods = npmRoot.empty() ? L"" : JoinPath(npmRoot, L"node_modules");

    std::vector<std::wstring> forbidden = {
        L"C:\\Users",
        pf,
        pf86,
        pf.empty() ? L"" : JoinPath(pf, L"Common Files"),
        pf86.empty() ? L"" : JoinPath(pf86, L"Common Files"),
        pf.empty() ? L"" : JoinPath(pf, L"WindowsApps"),
        pd,
        pd.empty() ? L"" : JoinPath(pd, L"Package Cache"),
        userProf,
        GetKnownFolder(FOLDERID_Desktop),
        GetKnownFolder(FOLDERID_Documents),
        GetKnownFolder(FOLDERID_Downloads),
        userProf.empty() ? L"" : JoinPath(userProf, L"AppData"),
        localApp,
        localApp.empty() ? L"" : JoinPath(localApp, L"Package Cache"),
        localApp.empty() ? L"" : JoinPath(localApp, L"Programs"),
        localApp.empty() ? L"" : JoinPath(localApp, L"Packages"),
        roaming,
        npmRoot,
        nodeMods,
        userProf.empty() ? L"" : JoinPath(userProf, L".codex"),
        userProf.empty() ? L"" : JoinPath(userProf, L".codex\\.sandbox-bin")
    };
    if (PathEqualsAny(canon, forbidden)) return false;

    // Also reject direct @scope container under npm\node_modules (must point to @scope\pkg)
    if (!nodeMods.empty()) {
        std::wstring nmCanon = CanonicalKey(nodeMods) + L"\\";
        if (StartsWithI(canon, nmCanon)) {
            std::wstring rel = canon.substr(nmCanon.size());
            if (!rel.empty() && rel[0] == L'@' && rel.find(L'\\') == std::wstring::npos) {
                return false;
            }
        }
    }

    // Require at least 2 path segments below drive root (e.g. C:\Vendor\App)
    size_t slashes = 0;
    for (wchar_t c : canon) {
        if (c == L'\\') ++slashes;
    }
    if (slashes < 2) return false;

    return true;
}

AppInventoryReport ScanAllInstalledApps(std::atomic<bool>& cancelFlag) {
    auto t0 = std::chrono::steady_clock::now();
    AppInventoryReport report;
    std::unordered_set<std::wstring> claimedLocations;

    CollectWin32AppsFromHive(HKEY_LOCAL_MACHINE, true, false, cancelFlag, claimedLocations, report.apps);
    if (!cancelFlag.load()) CollectWin32AppsFromHive(HKEY_LOCAL_MACHINE, true, true, cancelFlag, claimedLocations, report.apps);
    if (!cancelFlag.load()) CollectWin32AppsFromHive(HKEY_CURRENT_USER, false, false, cancelFlag, claimedLocations, report.apps);
    if (!cancelFlag.load()) {
        CollectWin32AppsFromHive(HKEY_CURRENT_USER, false, false, cancelFlag, claimedLocations, report.apps,
                                 L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall");
    }

    // Mirror registry entry deduplication across Win32/MSI entries
    {
        std::unordered_map<std::wstring, size_t> sigToIdx;
        std::vector<InstalledAppInfo> deduped;
        deduped.reserve(report.apps.size());
        for (auto& a : report.apps) {
            if (a.source == AppSourceKind::Win32Msi) {
                std::wstring locKey = a.installLocation.empty() ? ToLower(a.packageId) : CanonicalKey(a.installLocation);
                std::wstring sig = ToLower(a.displayName) + L"|" + ToLower(a.displayVersion) + L"|" +
                                   locKey + L"|" + ToLower(a.uninstallCommand);
                auto it = sigToIdx.find(sig);
                if (it != sigToIdx.end()) {
                    auto& existing = deduped[it->second];
                    if (!a.regPath.empty() && !EqualsI(a.regPath, existing.regPath)) {
                        bool already = false;
                        for (const auto& er : existing.extraRegPaths) {
                            if (EqualsI(er, a.regPath)) { already = true; break; }
                        }
                        if (!already) existing.extraRegPaths.push_back(a.regPath);
                    }
                    continue;
                }
                sigToIdx[sig] = deduped.size();
            }
            deduped.push_back(std::move(a));
        }
        report.apps = std::move(deduped);
    }

    if (!cancelFlag.load()) DiscoverSiblingOrphanVersions(claimedLocations, cancelFlag, report.apps);
    if (!cancelFlag.load()) CollectMsixApps(cancelFlag, report.apps);
    if (!cancelFlag.load()) CollectNpmAndCodexCli(cancelFlag, report.apps);

    // Compute strict per-product family keys and sibling version counts
    std::unordered_map<std::wstring, size_t> familyCounts;
    std::unordered_map<std::wstring, uint64_t> familyBytes;
    std::unordered_map<std::wstring, std::wstring> familyTitle;
    for (auto& app : report.apps) {
        app.familyKey = ComputeAppFamilyKey(app);
        ++familyCounts[app.familyKey];
        familyBytes[app.familyKey] += app.estimatedBytes;
        if (app.source != AppSourceKind::OrphanVersion || app.packageId == L"codex-command-runner") {
            auto& t = familyTitle[app.familyKey];
            if (app.displayName.size() > t.size()) t = app.displayName;
        }
    }
    for (auto& app : report.apps) {
        app.siblingVersionCount = familyCounts[app.familyKey];
        auto it = familyTitle.find(app.familyKey);
        std::wstring base = (it != familyTitle.end()) ? it->second : app.displayName;
        app.groupDisplayName = (app.source == AppSourceKind::Win32Msi || app.source == AppSourceKind::OrphanVersion)
                                   && app.packageId != L"codex-command-runner"
                                   ? ComputeGroupTitle(base) : base;
    }
    for (const auto& kv : familyCounts) {
        if (kv.second >= 2) ++report.multiVersionAppCount;
    }

    std::sort(report.apps.begin(), report.apps.end(), [&](const InstalledAppInfo& a, const InstalledAppInfo& b) {
        bool am = a.siblingVersionCount >= 2;
        bool bm = b.siblingVersionCount >= 2;
        if (am != bm) return am > bm;
        if (a.familyKey != b.familyKey) {
            uint64_t fa = familyBytes[a.familyKey], fb = familyBytes[b.familyKey];
            if (fa != fb) return fa > fb;
            return a.familyKey < b.familyKey;
        }
        int c = CompareVersionStrings(a.displayVersion, b.displayVersion);
        if (c != 0) return c > 0;
        bool ao = a.source == AppSourceKind::OrphanVersion;
        bool bo = b.source == AppSourceKind::OrphanVersion;
        if (ao != bo) return bo;
        return a.uniqueId < b.uniqueId;
    });

    report.durationSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return report;
}

OfficialUninstallResult RunOfficialUninstall(const InstalledAppInfo& app, std::atomic<bool>& cancelFlag) {
    OfficialUninstallResult res;
    std::wstring cmd = ExpandEnv(Trim(app.uninstallCommand));
    if (cmd.empty()) {
        res.launched = false;
        res.stillPresent = CheckAppStillPresent(app);
        res.message = L"该条目缺少官方卸载程序，建议直接使用“强力删除”";
        return res;
    }

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE,
                        app.source == AppSourceKind::MsixAppx ? CREATE_NO_WINDOW : 0,
                        nullptr, nullptr, &si, &pi)) {
        DWORD err = GetLastError();
        res.launched = false;
        res.stillPresent = CheckAppStillPresent(app);
        res.message = L"无法启动官方卸载程序，错误码 " + std::to_wstring(err);
        return res;
    }

    res.launched = true;
    while (!cancelFlag.load(std::memory_order_relaxed)) {
        if (WaitForSingleObject(pi.hProcess, 200) == WAIT_OBJECT_0) break;
    }
    DWORD exitCode = 0;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    res.exitCode = exitCode;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    // Wait up to 1.5s for async stub uninstallers to finish cleanup
    for (int i = 0; i < 6 && !cancelFlag.load(); ++i) {
        if (!CheckAppStillPresent(app)) break;
        Sleep(250);
    }
    res.stillPresent = CheckAppStillPresent(app);
    if (!res.stillPresent && exitCode == 0) {
        res.message = L"官方卸载已完成";
    } else if (res.stillPresent) {
        res.message = L"官方卸载退出码 " + std::to_wstring(exitCode) + L"，但程序目录或注册表条目仍存在";
    } else {
        res.message = L"官方卸载已退出（代码 " + std::to_wstring(exitCode) + L"）";
    }
    return res;
}

ForceRemoveResult ForceManualUninstallApp(
    const InstalledAppInfo& app,
    const std::wstring& backupDir,
    std::atomic<bool>& cancelFlag) {
    ForceRemoveResult res;
    ComGuard com(COINIT_APARTMENTTHREADED);

    // Step A: Terminate running processes holding files inside target
    if (!app.installLocation.empty() && PathExistsRaw(app.installLocation)) {
        res.processesTerminated = TerminateProcessesFromTarget(app.installLocation, app.isSingleFileTarget);
    }

    // Step B: Auto-backup Uninstall registry key(s) to UTF-16LE .reg
    {
        std::vector<CleanItem> bkpItems;
        if (!app.regPath.empty()) {
            CleanItem ci;
            ci.path = app.regPath;
            ci.actionKind = ItemActionKind::DeleteRegistryKey;
            bkpItems.push_back(std::move(ci));
        }
        for (const auto& er : app.extraRegPaths) {
            if (er.empty()) continue;
            CleanItem ci;
            ci.path = er;
            ci.actionKind = ItemActionKind::DeleteRegistryKey;
            bkpItems.push_back(std::move(ci));
        }
        if (!bkpItems.empty()) {
            std::wstring bkpErr;
            scanners::ExportRegistryBackup(bkpItems, backupDir, res.regBackupFile, bkpErr);
        }
    }

    // Step C: Delete target files/directories
    std::wstring winAppsPrefix = CanonicalKey(JoinPath(GetEnvVar(L"ProgramFiles"), L"WindowsApps")) + L"\\";
    bool isInWindowsApps = !app.installLocation.empty() && StartsWithI(CanonicalKey(app.installLocation), winAppsPrefix);

    if (app.source == AppSourceKind::MsixAppx) {
        std::wstring psCmd = L"powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command \"Remove-AppxPackage -Package '" +
                             app.packageId + L"' -ErrorAction SilentlyContinue; Remove-AppxPackage -AllUsers -Package '" +
                             app.packageId + L"' -ErrorAction SilentlyContinue\"";
        STARTUPINFOW si = {};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi = {};
        if (CreateProcessW(nullptr, psCmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 15000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    if (app.isSingleFileTarget) {
        if (!app.installLocation.empty() && PathExistsRaw(app.installLocation)) {
            ClearReadOnlyAttributesRecursive(app.installLocation, cancelFlag);
            DeleteStats ds;
            if (DeleteSingleFileFast(app.installLocation, ds)) {
                res.filesRemoved += ds.filesDeleted;
                res.bytesReclaimed += ds.bytesDeleted;
            } else if (MoveFileExW(app.installLocation.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
                res.scheduledRebootDelete = true;
            }
        }
    } else if (!app.installLocation.empty() && IsDirectoryRaw(app.installLocation) && !isInWindowsApps &&
               IsSafeDedicatedAppDir(app.installLocation)) {
        ClearReadOnlyAttributesRecursive(app.installLocation, cancelFlag);
        DeleteStats ds;
        DeleteDirectoryContentsFast(app.installLocation, cancelFlag, ds, true);
        res.filesRemoved += ds.filesDeleted;
        res.bytesReclaimed += ds.bytesDeleted;
        if (IsDirectoryRaw(app.installLocation)) {
            ScheduleDeleteRemainingOnReboot(app.installLocation, cancelFlag, res.scheduledRebootDelete);
        }
    }

    for (const auto& extra : app.extraPaths) {
        if (extra.empty() || !PathExistsRaw(extra)) continue;
        if (IsDirectoryRaw(extra)) {
            if (IsSafeDedicatedAppDir(extra)) {
                ClearReadOnlyAttributesRecursive(extra, cancelFlag);
                DeleteStats ds;
                DeleteDirectoryContentsFast(extra, cancelFlag, ds, true);
                res.filesRemoved += ds.filesDeleted;
                res.bytesReclaimed += ds.bytesDeleted;
            }
        } else {
            ClearReadOnlyAttributesRecursive(extra, cancelFlag);
            DeleteStats ds;
            if (DeleteSingleFileFast(extra, ds)) {
                res.filesRemoved += ds.filesDeleted;
                res.bytesReclaimed += ds.bytesDeleted;
            }
        }
    }

    // Step D: Delete Uninstall registry key(s) respecting WOW64 view
    auto deleteOneRegKey = [&](const std::wstring& fullRegPath) -> bool {
        if (fullRegPath.empty()) return false;
        HKEY root = nullptr;
        std::wstring sub;
        if (!ParseRegistryPath(fullRegPath, root, sub)) return false;
        REGSAM wow = app.isWow32 ? KEY_WOW64_32KEY : KEY_WOW64_64KEY;
        if (ToLower(fullRegPath).find(L"\\wow6432node\\") != std::wstring::npos) {
            wow = KEY_WOW64_64KEY;
        }
        size_t slash = sub.rfind(L'\\');
        if (slash == std::wstring::npos || slash + 1 >= sub.size()) return false;
        std::wstring parentSub = sub.substr(0, slash);
        std::wstring leafKey = sub.substr(slash + 1);
        HKeyGuard hParent;
        if (RegOpenKeyExW(root, parentSub.c_str(), 0, KEY_ENUMERATE_SUB_KEYS | DELETE | KEY_SET_VALUE | wow, &hParent) != ERROR_SUCCESS) {
            return false;
        }
        LSTATUS st1 = RegDeleteTreeW(hParent, leafKey.c_str());
        LSTATUS st2 = RegDeleteKeyExW(hParent, leafKey.c_str(), wow, 0);
        return (st1 == ERROR_SUCCESS || st2 == ERROR_SUCCESS || st2 == ERROR_FILE_NOT_FOUND);
    };
    if (!app.regPath.empty()) {
        res.regKeyRemoved = deleteOneRegKey(app.regPath);
    }
    for (const auto& er : app.extraRegPaths) {
        if (!er.empty()) deleteOneRegKey(er);
    }

    // Step E: Clean orphaned Desktop & Start Menu shortcuts pointing into target
    if (!app.installLocation.empty() && !isInWindowsApps) {
        std::wstring prefixKey = CanonicalKey(app.installLocation);
        if (!app.isSingleFileTarget && !prefixKey.empty() && prefixKey.back() != L'\\') {
            prefixKey.push_back(L'\\');
        }
        for (const auto& scDir : {GetKnownFolder(FOLDERID_Desktop), GetKnownFolder(FOLDERID_PublicDesktop),
                                  GetKnownFolder(FOLDERID_Programs), GetKnownFolder(FOLDERID_CommonPrograms)}) {
            RemoveMatchingShortcutsInDir(scDir, prefixKey, app.isSingleFileTarget, 0, res.shortcutsRemoved);
        }
    }

    bool targetGone = app.installLocation.empty() || isInWindowsApps || !PathExistsRaw(app.installLocation);
    res.succeeded = (targetGone && (app.regPath.empty() || res.regKeyRemoved)) || res.scheduledRebootDelete;
    if (res.scheduledRebootDelete) {
        res.message = L"已清理大部分文件，剩余被锁定组件已计划重启后自动删除";
    } else if (res.succeeded) {
        res.message = L"强力删除完成：移除 " + std::to_wstring(res.filesRemoved) + L" 个文件、释放 " +
                      FormatBytes(res.bytesReclaimed) + L"，清理快捷方式 " + std::to_wstring(res.shortcutsRemoved) + L" 个";
    } else if (isInWindowsApps) {
        res.message = L"WindowsApps 目录受 TrustedInstaller 保护，已尝试调用 Remove-AppxPackage 并清理用户数据";
    } else {
        res.message = L"强力删除部分完成，仍有文件或注册表项未能移除";
    }
    return res;
}

ScanReport ScanPostUninstallResidue(const InstalledAppInfo& app, std::atomic<bool>& cancelFlag) {
    ScanReport rep;
    std::wstring token = NormalizeAppToken(app.familyKey.empty() ? app.displayName : app.familyKey);
    if (token.size() < 4) return rep;

    RuleResult rule;
    rule.id = "app_uninstall_residue";
    rule.category = CategoryId::InstallLeftovers;
    rule.name = L"卸载残留: " + app.displayName;
    rule.description = L"卸载后定向追踪到的 AppData / ProgramData 配置与缓存残留";
    rule.risk = RiskLevel::Moderate;

    bool hasSiblings = (app.siblingVersionCount > 1);
    for (const auto& root : {GetKnownFolder(FOLDERID_RoamingAppData), GetKnownFolder(FOLDERID_LocalAppData), GetKnownFolder(FOLDERID_ProgramData)}) {
        if (root.empty() || !IsDirectoryRaw(root)) continue;
        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileW(JoinPath(root, L"*").c_str(), &wfd));
        if (!fg.valid()) continue;
        do {
            if (cancelFlag.load(std::memory_order_relaxed)) break;
            if (!(wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            std::wstring name = wfd.cFileName;
            if (name[0] == L'.' || IsProtectedDirectoryName(name)) continue;
            if (NormalizeAppToken(name) == token) {
                std::wstring full = JoinPath(root, name);
                TreeStats st = MeasureDirectoryTree(full, cancelFlag, 4, 2500);
                CleanItem ci;
                ci.path = full;
                ci.sizeBytes = st.totalBytes;
                ci.actionKind = ItemActionKind::DeleteDirectoryTree;
                ci.detail = hasSiblings
                                ? L"同系列仍有其他版本并存，共享配置目录默认保留（如需彻底清空可手动勾选）"
                                : L"匹配软件名的配置/缓存残留";
                ci.selected = !hasSiblings;
                rule.items.push_back(std::move(ci));
            }
        } while (FindNextFileW(fg, &wfd));
    }

    if (!rule.items.empty()) rep.rules.push_back(std::move(rule));
    return rep;
}

std::string AppInventoryToJson(const AppInventoryReport& report, const std::wstring& filterKeyword) {
    std::wstring q = ToLowerTrim(filterKeyword);
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"durationSeconds\": " << report.durationSeconds << ",\n";
    oss << "  \"totalApps\": " << report.apps.size() << ",\n";
    oss << "  \"multiVersionAppCount\": " << report.multiVersionAppCount << ",\n";
    oss << "  \"apps\": [\n";

    bool first = true;
    for (const auto& a : report.apps) {
        if (!q.empty()) {
            std::wstring hay = ToLower(a.displayName + L" " + a.packageId + L" " + a.familyKey + L" " + a.installLocation);
            if (hay.find(q) == std::wstring::npos) continue;
        }
        if (!first) oss << ",\n";
        first = false;
        oss << "    { \"displayName\": \"" << JsonEscape(WideToUtf8(a.displayName))
            << "\", \"familyKey\": \"" << JsonEscape(WideToUtf8(a.familyKey))
            << "\", \"packageId\": \"" << JsonEscape(WideToUtf8(a.packageId))
            << "\", \"version\": \"" << JsonEscape(WideToUtf8(a.displayVersion))
            << "\", \"source\": " << static_cast<int>(a.source)
            << ", \"installLocation\": \"" << JsonEscape(WideToUtf8(a.installLocation))
            << "\", \"estimatedBytes\": " << a.estimatedBytes
            << ", \"siblingVersionCount\": " << a.siblingVersionCount
            << ", \"uninstallerMissing\": " << (a.uninstallerMissing ? "true" : "false")
            << " }";
    }
    oss << "\n  ]\n}\n";
    return oss.str();
}

} // namespace sysclean
