#include "ui/i18n.hpp"
#include "engine/history.hpp"
#include "engine/policy.hpp"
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

bool IsSafePackageFullName(const std::wstring& pkgId) {
    if (pkgId.empty() || pkgId.size() > 260) return false;
    for (wchar_t c : pkgId) {
        bool ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
                  (c >= L'0' && c <= L'9') || c == L'.' || c == L'_' ||
                  c == L'-' || c == L'+' || c == L'~';
        if (!ok) return false;
    }
    return true;
}

std::wstring EscapePsSingleQuoted(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size() + 4);
    for (wchar_t c : s) {
        if (c == L'\'') out += L"''";
        else out.push_back(c);
    }
    return out;
}

bool HasReparsePointOnSelfOrAncestor(const std::wstring& rawPath, std::wstring& outReparseAt) {
    outReparseAt.clear();
    std::wstring cur = TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(rawPath))));
    if (cur.size() < 3 || !IsFixedLocalPath(cur)) return false;
    while (cur.size() > 3) {
        DWORD attrs = GetFileAttributesW(ToLongPath(cur).c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES && IsReparsePoint(attrs)) {
            outReparseAt = cur;
            return true;
        }
        std::wstring parent = GetParentDir(cur);
        if (parent.empty() || parent == cur) break;
        cur = parent;
    }
    return false;
}

std::wstring ResolveFinalPathCanonical(const std::wstring& rawPath) {
    std::wstring clean = TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(rawPath))));
    if (clean.empty() || !IsFixedLocalPath(clean)) return {};
    HANDLE h = CreateFileW(
        ToLongPath(clean).c_str(),
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    wchar_t buf[1024] = {};
    DWORD len = GetFinalPathNameByHandleW(h, buf, 1024, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(h);
    if (len == 0 || len >= 1024) return {};
    std::wstring resolved(buf, len);
    std::wstring canon = CanonicalKey(resolved);
    return IsFixedLocalPath(canon) ? canon : std::wstring{};
}

std::wstring NormalizeRegKeyForCompare(const std::wstring& fullRegPath, bool isWow32) {
    std::wstring explicitPath = FormatExplicitRegistryPath(fullRegPath, isWow32);
    if (explicitPath.empty()) return {};
    HKEY root = nullptr;
    std::wstring sub;
    if (!ParseRegistryPath(explicitPath, root, sub)) return {};
    sub = TrimTrailingSlash(NormalizeSlashes(sub));
    while (!sub.empty() && sub.front() == L'\\') sub.erase(sub.begin());
    std::wstring prefix;
    if (root == HKEY_LOCAL_MACHINE) prefix = L"hklm";
    else if (root == HKEY_CURRENT_USER) prefix = L"hkcu";
    else if (root == HKEY_CLASSES_ROOT) prefix = L"hkcr";
    else if (root == HKEY_USERS) prefix = L"hku";
    else return {};
    return prefix + L"\\" + ToLower(sub);
}

bool RegistryPathsOverlap(const std::wstring& normA, const std::wstring& normB) {
    if (normA.empty() || normB.empty()) return false;
    if (normA == normB) return true;
    return StartsWithI(normB, normA + L"\\") || StartsWithI(normA, normB + L"\\");
}

bool IsSafeUninstallRegistryPath(const std::wstring& fullRegPath, std::wstring& outReason) {
    if (fullRegPath.empty()) return true;
    HKEY root = nullptr;
    std::wstring sub;
    if (!ParseRegistryPath(fullRegPath, root, sub)) {
        outReason = sysclean::i18n::Text(L"无效的注册表路径: ") + fullRegPath;
        return false;
    }
    sub = TrimTrailingSlash(NormalizeSlashes(sub));
    while (!sub.empty() && sub.front() == L'\\') sub.erase(sub.begin());
    if (sub.find(L'\\') == std::wstring::npos) {
        outReason = sysclean::i18n::Text(L"受保护的顶层注册表键: ") + fullRegPath;
        return false;
    }
    std::wstring lowSub = ToLower(sub);
    static const wchar_t* kProtectedSubKeys[] = {
        L"software",
        L"software\\classes",
        L"software\\microsoft",
        L"software\\microsoft\\windows",
        L"software\\microsoft\\windows\\currentversion",
        L"software\\microsoft\\windows\\currentversion\\uninstall",
        L"software\\wow6432node",
        L"software\\wow6432node\\microsoft",
        L"software\\wow6432node\\microsoft\\windows",
        L"software\\wow6432node\\microsoft\\windows\\currentversion",
        L"software\\wow6432node\\microsoft\\windows\\currentversion\\uninstall",
        L"software\\microsoft\\windows\\currentversion\\appx",
        L"software\\microsoft\\windows\\currentversion\\appx\\appxalluserstore",
        L"software\\microsoft\\windows\\currentversion\\appx\\appxalluserstore\\applications"
    };
    for (const wchar_t* pk : kProtectedSubKeys) {
        if (lowSub == pk) {
            outReason = sysclean::i18n::Text(L"受保护的公共注册表容器键: ") + fullRegPath;
            return false;
        }
    }
    return true;
}

bool PathsConflict(const std::wstring& canonA, const std::wstring& canonB, std::wstring& outRelation) {
    if (canonA.empty() || canonB.empty()) return false;
    if (canonA == canonB) {
        outRelation = sysclean::i18n::Text(L"路径完全相同");
        return true;
    }
    std::wstring prefA = (canonA.back() == L'\\') ? canonA : (canonA + L"\\");
    std::wstring prefB = (canonB.back() == L'\\') ? canonB : (canonB + L"\\");
    if (StartsWithI(canonB, prefA)) {
        outRelation = sysclean::i18n::Text(L"目标路径包含其他已安装应用的子目录(父目录冲突)");
        return true;
    }
    if (StartsWithI(canonA, prefB)) {
        outRelation = sysclean::i18n::Text(L"目标路径位于其他已安装应用目录内(子目录冲突)");
        return true;
    }
    return false;
}

size_t CountBackslashes(const std::wstring& canon) {
    size_t slashes = 0;
    for (wchar_t c : canon) {
        if (c == L'\\') ++slashes;
    }
    return slashes;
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

bool IsSafeTargetPath(
    const std::wstring& rawPath,
    bool isDirectoryTarget,
    const ForceUninstallHooks* hooks,
    std::wstring& outReason,
    bool& outIsReparse) {
    outIsReparse = false;
    std::wstring clean = TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(rawPath))));
    if (clean.empty() || !IsFixedLocalPath(clean)) {
        outReason = sysclean::i18n::Text(L"目标路径不是有效的本地固定磁盘路径: ") + rawPath;
        return false;
    }

    if (hooks && hooks->customReparseOrSafetyCheck) {
        std::wstring hookReason;
        if (!hooks->customReparseOrSafetyCheck(clean, hookReason)) {
            outIsReparse = (hookReason.find(L"重解析") != std::wstring::npos ||
                            hookReason.find(L"reparse") != std::wstring::npos ||
                            hookReason.find(L"符号链接") != std::wstring::npos);
            outReason = hookReason.empty() ? (sysclean::i18n::Text(L"安全策略拒绝路径: ") + clean) : hookReason;
            return false;
        }
    }

    std::wstring reparseAt;
    if (HasReparsePointOnSelfOrAncestor(clean, reparseAt)) {
        outIsReparse = true;
        outReason = sysclean::i18n::Text(L"检测到重解析点/符号链接/联接点，已中止以防跨目录误删: ") + reparseAt;
        return false;
    }

    std::wstring canon = CanonicalKey(clean);
    std::wstring winDir = GetWindowsDir();
    std::wstring winCanon = winDir.empty() ? L"" : CanonicalKey(winDir);
    auto checkNotWindowsOrShallow = [&](const std::wstring& c) -> bool {
        if (c.size() <= 3 || CountBackslashes(c) < 2) {
            outReason = sysclean::i18n::Text(L"路径层级过浅，拒绝操作根目录或顶层目录: ") + clean;
            return false;
        }
        if (!winCanon.empty() && (c == winCanon || StartsWithI(c, winCanon + L"\\"))) {
            outReason = sysclean::i18n::Text(L"禁止操作 Windows 系统目录内路径: ") + clean;
            return false;
        }
        return true;
    };

    if (!checkNotWindowsOrShallow(canon)) return false;

    std::wstring resolved = ResolveFinalPathCanonical(clean);
    if (resolved.empty() && PathExistsRaw(clean)) {
        outReason = sysclean::i18n::Text(L"无法解析目标真实路径，已中止操作: ") + clean;
        return false;
    }
    if (!resolved.empty() && resolved != canon) {
        if (!checkNotWindowsOrShallow(resolved)) return false;
        if (isDirectoryTarget && !IsSafeDedicatedAppDir(resolved)) {
            outReason = sysclean::i18n::Text(L"解析后的真实目录属于受保护路径: ") + resolved;
            return false;
        }
    }

    if (isDirectoryTarget) {
        if (!IsSafeDedicatedAppDir(clean)) {
            outReason = sysclean::i18n::Text(L"目标目录属于受保护的系统或公共容器目录: ") + clean;
            return false;
        }
    } else {
        if (IsSystemHostBinary(clean) || IsCriticalProcessName(clean)) {
            outReason = sysclean::i18n::Text(L"禁止删除系统关键可执行文件: ") + clean;
            return false;
        }
    }
    return true;
}

bool CheckNestedReparsePointConflict(
    const std::wstring& dirPath,
    const std::vector<std::wstring>& otherCanonPaths,
    std::wstring& outReason) {
    if (dirPath.empty() || !IsDirectoryRaw(dirPath)) return false;
    std::wstring selfCanon = CanonicalKey(dirPath);
    std::wstring selfPrefix = (selfCanon.back() == L'\\') ? selfCanon : (selfCanon + L"\\");
    std::wstring winDir = GetWindowsDir();
    std::wstring winCanon = winDir.empty() ? L"" : CanonicalKey(winDir);

    struct Frame { std::wstring path; int depth; };
    std::vector<Frame> stack;
    stack.push_back({dirPath, 0});
    size_t visited = 0;

    while (!stack.empty() && visited < 1500) {
        Frame f = std::move(stack.back());
        stack.pop_back();
        if (f.depth > 6) {
            outReason = sysclean::i18n::Text(L"目录层级过深，无法完整核验嵌套重解析点: ") + f.path;
            return true;
        }

        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileW(JoinPath(ToLongPath(f.path), L"*").c_str(), &wfd));
        if (!fg.valid()) continue;

        do {
            const wchar_t* n = wfd.cFileName;
            if (n[0] == L'.' && (n[1] == L'\0' || (n[1] == L'.' && n[2] == L'\0'))) continue;
            if (++visited >= 1500) break;
            std::wstring child = JoinPath(f.path, n);
            if (IsReparsePoint(wfd.dwFileAttributes)) {
                std::wstring resolved = ResolveFinalPathCanonical(child);
                if (!resolved.empty()) {
                    if (!winCanon.empty() && (resolved == winCanon || StartsWithI(resolved, winCanon + L"\\"))) {
                        outReason = sysclean::i18n::Text(L"目录内包含指向 Windows 系统目录的重解析点: ") + child;
                        return true;
                    }
                    std::wstring rel;
                    for (const auto& op : otherCanonPaths) {
                        if (PathsConflict(resolved, op, rel)) {
                            outReason = sysclean::i18n::Text(L"目录内重解析点指向其他应用路径 (") + child + L" -> " + resolved + L")";
                            return true;
                        }
                    }
                    if (!StartsWithI(resolved, selfPrefix) && resolved != selfCanon && !IsSafeDedicatedAppDir(resolved)) {
                        outReason = sysclean::i18n::Text(L"目录内包含指向受保护目录的重解析点: ") + child;
                        return true;
                    }
                }
                continue;
            }
            if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                stack.push_back({std::move(child), f.depth + 1});
            }
        } while (FindNextFileW(fg, &wfd));
    }
    return false;
}

MsixCommandOutcome RunSystemMsixRemove(
    const InstalledAppInfo& app,
    uint32_t timeoutMs,
    std::atomic<bool>& cancelFlag,
    const ForceUninstallHooks* hooks) {
    if (hooks && hooks->removeMsixPackage) {
        return hooks->removeMsixPackage(app, app.isMachineScope, timeoutMs, cancelFlag);
    }

    MsixCommandOutcome out;
    if (!IsSafePackageFullName(app.packageId)) {
        out.stillPresentAfter = true;
        out.errorMessage = sysclean::i18n::Text(L"MSIX 包完整名称非法或为空: ") + app.packageId;
        return out;
    }

    auto parsed = ParseMsixFullName(app.packageId);
    std::wstring escapedFull = EscapePsSingleQuoted(app.packageId);
    std::wstring scopeFlag = app.isMachineScope ? L"-AllUsers " : L"";

    std::wstring getCmd = L"Get-AppxPackage " + scopeFlag;
    if (parsed.valid && IsSafePackageFullName(parsed.name)) {
        getCmd += L"-Name '" + EscapePsSingleQuoted(parsed.name) + L"' ";
    }
    getCmd += L"-ErrorAction Stop | Where-Object { $_.PackageFullName -eq '" + escapedFull + L"' }";

    wchar_t sysBuf[MAX_PATH] = {};
    UINT sysLen = GetSystemDirectoryW(sysBuf, MAX_PATH);
    if (sysLen == 0 || sysLen >= MAX_PATH) {
        out.launched = false;
        out.stillPresentAfter = true;
        out.errorMessage = sysclean::i18n::Text(L"无法获取 Windows 系统目录路径以定位 PowerShell");
        return out;
    }
    std::wstring psExe = JoinPath(std::wstring(sysBuf, sysLen), L"WindowsPowerShell\\v1.0\\powershell.exe");
    if (!PathExistsRaw(psExe)) {
        out.launched = false;
        out.stillPresentAfter = true;
        out.errorMessage = sysclean::i18n::Text(L"未找到系统 PowerShell 可执行文件: ") + psExe;
        return out;
    }

    std::wstring cmd =
        L"\"" + psExe + L"\" -NoProfile -NonInteractive -WindowStyle Hidden -Command \""
        L"$ErrorActionPreference = 'Stop'; "
        L"Remove-AppxPackage " + scopeFlag + L"-Package '" + escapedFull + L"' -ErrorAction Stop; "
        L"$rem = @(" + getCmd + L"); "
        L"if ($rem.Count -gt 0) { exit 2 }\"";

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(psExe.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        DWORD err = GetLastError();
        out.launched = false;
        out.stillPresentAfter = true;
        out.errorMessage = sysclean::i18n::Text(L"无法启动系统包管理命令 Remove-AppxPackage，错误码 ") + std::to_wstring(err);
        return out;
    }

    out.launched = true;
    ULONGLONG startMs = GetTickCount64();
    bool waitFailed = false;
    bool exitCodeReadFailed = false;
    while (true) {
        DWORD wait = WaitForSingleObject(pi.hProcess, 100);
        if (wait == WAIT_OBJECT_0) {
            DWORD code = 0;
            if (!GetExitCodeProcess(pi.hProcess, &code)) {
                exitCodeReadFailed = true;
                out.exitCode = static_cast<uint32_t>(-1);
                out.errorMessage = sysclean::i18n::Text(L"无法读取 MSIX 系统包管理器退出码，状态未明（已按失败中止）");
            } else {
                out.exitCode = code;
            }
            break;
        }
        if (wait == WAIT_FAILED) {
            DWORD werr = GetLastError();
            waitFailed = true;
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 1500);
            out.exitCode = static_cast<uint32_t>(-1);
            out.errorMessage = sysclean::i18n::Text(L"等待 MSIX 系统包管理器进程失败，错误码 ") + std::to_wstring(werr);
            break;
        }
        if (cancelFlag.load(std::memory_order_relaxed)) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 1500);
            out.cancelled = true;
            out.exitCode = 1;
            out.errorMessage = sysclean::i18n::Text(L"MSIX 卸载已取消");
            break;
        }
        if (timeoutMs > 0 && (GetTickCount64() - startMs) >= timeoutMs) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 1500);
            out.timedOut = true;
            out.exitCode = 1;
            out.errorMessage = sysclean::i18n::Text(L"MSIX 系统包管理器执行超时（已超过 ") + std::to_wstring(timeoutMs / 1000) + sysclean::i18n::Text(L" 秒）");
            break;
        }
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    // Fail closed unless Remove-AppxPackage AND Get-AppxPackage verification both exited 0 without errors
    if (out.cancelled || out.timedOut || waitFailed || exitCodeReadFailed || out.exitCode != 0) {
        out.stillPresentAfter = true;
        if (out.errorMessage.empty()) {
            if (out.exitCode == 2) {
                out.errorMessage = sysclean::i18n::Text(L"Remove-AppxPackage 已运行，但 Get-AppxPackage 校验发现目标完整包仍存在于指定作用域中");
            } else {
                out.errorMessage = sysclean::i18n::Text(L"MSIX 系统包管理器卸载或 Get-AppxPackage 校验失败（退出码 ") + std::to_wstring(out.exitCode) + L"）";
            }
        }
    } else {
        out.stillPresentAfter = false;
    }
    return out;
}

bool CheckAppStillPresent(const InstalledAppInfo& app) {
    if (app.source == AppSourceKind::MsixAppx) {
        if (!app.packageId.empty()) {
            const std::wstring hkcuPkg =
                L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages\\" +
                app.packageId;
            HKeyGuard hCu;
            LSTATUS stCu = RegOpenKeyExW(HKEY_CURRENT_USER, hkcuPkg.c_str(), 0, KEY_READ, &hCu);
            if (stCu == ERROR_SUCCESS || stCu == ERROR_ACCESS_DENIED) return true;
            if (app.isMachineScope) {
                const std::wstring hklmPkg =
                    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\Applications\\" +
                    app.packageId;
                HKeyGuard hLm;
                LSTATUS stLm = RegOpenKeyExW(HKEY_LOCAL_MACHINE, hklmPkg.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hLm);
                if (stLm == ERROR_SUCCESS || stLm == ERROR_ACCESS_DENIED) return true;
            }
        }
        return !app.installLocation.empty() && IsDirectoryRaw(app.installLocation);
    }
    if (!app.regPath.empty()) {
        HKEY root = nullptr;
        std::wstring sub;
        if (ParseRegistryPath(app.regPath, root, sub)) {
            REGSAM wow = app.isWow32 ? KEY_WOW64_32KEY : KEY_WOW64_64KEY;
            if (ToLower(app.regPath).find(L"\\wow6432node\\") != std::wstring::npos) {
                wow = KEY_WOW64_64KEY;
            }
            HKeyGuard h;
            LSTATUS st = RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | wow, &h);
            if (st == ERROR_SUCCESS || st == ERROR_ACCESS_DENIED) return true;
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
    if (attrs == INVALID_FILE_ATTRIBUTES || IsReparsePoint(attrs)) return;
    if (attrs & FILE_ATTRIBUTE_READONLY) {
        SetFileAttributesW(lp.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
    }
    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) return;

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
            std::wstring imgBuf(4096, L'\0');
            DWORD imgLen = static_cast<DWORD>(imgBuf.size());
            bool gotImg = false;
            while (true) {
                if (QueryFullProcessImageNameW(hProc, 0, imgBuf.data(), &imgLen)) {
                    imgBuf.resize(imgLen);
                    gotImg = true;
                    break;
                }
                if (GetLastError() == ERROR_INSUFFICIENT_BUFFER && imgBuf.size() < 32768) {
                    imgBuf.resize(std::min<size_t>(imgBuf.size() * 2, 32768));
                    imgLen = static_cast<DWORD>(imgBuf.size());
                    continue;
                }
                break;
            }
            if (gotImg && !imgBuf.empty()) {
                std::wstring imgKey = CanonicalKey(imgBuf);
                bool matches = isSingleFile ? (imgKey == targetKey) : StartsWithI(imgKey, targetKey);
                if (matches && !IsCriticalProcessName(imgBuf)) {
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
            if (TerminateLockingProcess(lp.pid, terr, lp.processStartTime)) ++killed;
        }
    }
    return killed;
}

void RemoveMatchingShortcutsInDir(
    const std::wstring& dirPath,
    const std::wstring& targetPrefixKey,
    bool isSingleFile,
    int depth,
    size_t& outRemoved, const ProtectionPolicy& protection) {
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
            RemoveMatchingShortcutsInDir(full, targetPrefixKey, isSingleFile, depth + 1, outRemoved, protection);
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
                            if (!protection.Blocks(full) && DeleteFileW(ToLongPath(full).c_str())) ++outRemoved;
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

bool ScheduleDeleteRemainingOnReboot(const std::wstring& dirPath, const std::atomic<bool>& cancelFlag,
                                     bool& anyScheduled, int depth = 0) {
    if(depth>128||cancelFlag.load())return false;
    WIN32_FIND_DATAW fd{};
    FindGuard fg(FindFirstFileW(JoinPath(ToLongPath(dirPath),L"*").c_str(),&fd));
    if(!fg.valid())return false;
    bool complete=true;
    do{
        if(cancelFlag.load())return false;
        std::wstring name=fd.cFileName;
        if(name==L"."||name==L"..")continue;
        auto child=JoinPath(dirPath,name);
        if(IsReparsePoint(fd.dwFileAttributes)||IsCloudPlaceholder(fd.dwFileAttributes)){
            complete=false;
        }else if(fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY){
            if(!ScheduleDeleteRemainingOnReboot(child,cancelFlag,anyScheduled,depth+1))complete=false;
        }else if(MoveFileExW(ToLongPath(child).c_str(),nullptr,MOVEFILE_DELAY_UNTIL_REBOOT)){
            anyScheduled=true;
        }else complete=false;
    }while(FindNextFileW(fg,&fd));
    if(GetLastError()!=ERROR_NO_MORE_FILES||!complete||cancelFlag.load())return false;
    if(!MoveFileExW(ToLongPath(dirPath).c_str(),nullptr,MOVEFILE_DELAY_UNTIL_REBOOT))return false;
    anyScheduled=true;
    return true;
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
        info.regPath = FormatExplicitRegistryPath((isMachine ? L"HKLM\\" : L"HKCU\\") + fullSub, isWow32);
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
                if (st.hitLimit || cancelFlag.load()) continue;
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

        if (!info.installLocation.empty() && IsDirectoryRaw(info.installLocation)) {
            TreeStats st = MeasureDirectoryTree(info.installLocation, cancelFlag, 3, 1000);
            info.estimatedBytes = st.totalBytes;
        }
        // Only measure shared family data folder for display fallback; never add to extraPaths to prevent shared family data loss
        if (info.estimatedBytes == 0 && !parsed.pubId.empty() && !localPkgsRoot.empty()) {
            std::wstring dataDir = JoinPath(localPkgsRoot, parsed.name + L"_" + parsed.pubId);
            if (IsDirectoryRaw(dataDir)) {
                TreeStats st = MeasureDirectoryTree(dataDir, cancelFlag, 4, 1500);
                info.estimatedBytes = st.totalBytes;
            }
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

bool IsValidNpmPackageName(std::wstring_view name) {
    if (name.empty() || name.size() > 214) return false;
    if (name.front() == L'-' || name.front() == L'.' || name.front() == L'_') return false;
    if (name.back() == L'.') return false;
    if (name.find(L"..") != std::wstring_view::npos) return false;
    size_t slashCount = 0;
    for (size_t i = 0; i < name.size(); ++i) {
        wchar_t c = name[i];
        if (c == L'/') {
            ++slashCount;
            if (slashCount > 1 || name.front() != L'@' || i <= 1 || i + 1 >= name.size()) return false;
            continue;
        }
        if (c == L'@') {
            if (i != 0) return false;
            continue;
        }
        bool ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
                  (c >= L'0' && c <= L'9') || c == L'-' || c == L'_' || c == L'.' || c == L'~';
        if (!ok) return false;
    }
    if (name.front() == L'@' && slashCount != 1) return false;
    if (slashCount) {
        size_t slash = name.find(L'/');
        if (name[1] == L'-' || name[1] == L'.' || name[1] == L'_' ||
            name[slash - 1] == L'.' || name[slash + 1] == L'-' ||
            name[slash + 1] == L'.' || name[slash + 1] == L'_') return false;
    }
    return true;
}

// npm uninstall acts on the package name, so never accept a manifest for a
// different directory or a stale entry pointing outside this user's prefix.
bool NpmPackageDirectoryMatches(const std::wstring& root, const std::wstring& name,
                                const std::wstring& path) {
    if (root.empty() || path.empty() || !IsValidNpmPackageName(name)) return false;
    std::wstring expected = JoinPath(JoinPath(root, L"node_modules"), name);
    return EqualsI(CanonicalKey(expected), CanonicalKey(path));
}

bool IsValidNpmBinName(std::wstring_view bin) {
    if (bin.empty() || bin.size() > 128) return false;
    if (bin == L"." || bin == L".." || bin.find(L"..") != std::wstring_view::npos) return false;
    if (bin.front() == L' ' || bin.back() == L' ' || bin.back() == L'.') return false;
    for (wchar_t c : bin) {
        if (c < 0x20 || c == L'/' || c == L'\\' || c == L':' || c == L'*' ||
            c == L'?' || c == L'"' || c == L'<' || c == L'>' || c == L'|') {
            return false;
        }
    }
    return true;
}

std::vector<std::wstring> ExtractNpmBinNames(const std::string& json, const std::wstring& fallbackName) {
    std::vector<std::wstring> bins;
    try {
        // Object form: "bin": { "codex": "bin/codex.js" }
        std::regex objRe("\"bin\"\\s*:\\s*\\{([^}]*)\\}");
        std::smatch om;
        if (std::regex_search(json, om, objRe) && om.size() >= 2) {
            std::string inner = om[1].str();
            std::regex kvRe("\"([^\"]+)\"\\s*:");
            auto begin = std::sregex_iterator(inner.begin(), inner.end(), kvRe);
            auto end = std::sregex_iterator();
            for (auto it = begin; it != end; ++it) {
                std::wstring candidate = Utf8ToWide((*it)[1].str());
                if (IsValidNpmBinName(candidate)) bins.push_back(std::move(candidate));
            }
        } else {
            std::string single = ExtractJsonStringField(json, "bin");
            if (!single.empty() && !fallbackName.empty()) {
                size_t slash = fallbackName.rfind(L'/');
                std::wstring candidate = (slash == std::wstring::npos) ? fallbackName : fallbackName.substr(slash + 1);
                if (IsValidNpmBinName(candidate)) bins.push_back(std::move(candidate));
            }
        }
    } catch (...) {
        bins.clear();
    }
    return bins;
}

void CollectNpmAndCodexCli(const std::atomic<bool>& cancelFlag, std::vector<InstalledAppInfo>& out) {
    std::wstring roaming = GetKnownFolder(FOLDERID_RoamingAppData);
    std::wstring npmRoot = JoinPath(roaming, L"npm");
    std::wstring npmRootCanon = CanonicalKey(npmRoot);
    std::wstring nodeMods = JoinPath(npmRoot, L"node_modules");

    auto addNpmPackageDir = [&](const std::wstring& pkgDir) {
        std::wstring pjPath = JoinPath(pkgDir, L"package.json");
        WIN32_FILE_ATTRIBUTE_DATA fad = {};
        if (!GetFileAttributesExW(ToLongPath(pjPath).c_str(), GetFileExInfoStandard, &fad)) return;
        if ((fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || IsReparsePoint(fad.dwFileAttributes)) return;
        uint64_t pjSize = CombineFileSize(fad.nFileSizeHigh, fad.nFileSizeLow);
        if (pjSize == 0 || pjSize > 2ULL * 1024 * 1024) return;

        std::ifstream ifs(pjPath.c_str(), std::ios::binary);
        if (!ifs) return;
        std::string content(static_cast<size_t>(pjSize), '\0');
        ifs.read(content.data(), static_cast<std::streamsize>(pjSize));
        content.resize(static_cast<size_t>(ifs.gcount()));

        std::string nameUtf8;
        std::string verUtf8;
        try {
            nameUtf8 = ExtractJsonStringField(content, "name");
            verUtf8 = ExtractJsonStringField(content, "version");
        } catch (...) {
            return;
        }
        if (nameUtf8.empty() || nameUtf8 == "npm") return;

        std::wstring pkgName = Utf8ToWide(nameUtf8);
        if (!NpmPackageDirectoryMatches(npmRoot, pkgName, pkgDir)) return;

        InstalledAppInfo info;
        info.source = AppSourceKind::CliPackage;
        info.displayName = pkgName;
        info.packageId = pkgName;
        info.displayVersion = Utf8ToWide(verUtf8);
        info.publisher = L"npm global";
        info.installLocation = pkgDir;
        info.uniqueId = L"NPM:" + ToLower(info.displayName);
        info.uninstallCommand = L"npm uninstall -g " + info.packageId;

        auto bins = ExtractNpmBinNames(content, info.displayName);
        for (const auto& b : bins) {
            if (!IsValidNpmBinName(b)) continue;
            for (const wchar_t* ext : {L"", L".cmd", L".ps1", L".exe"}) {
                std::wstring shim = JoinPath(npmRoot, b + ext);
                if (!PathExistsRaw(shim) || IsDirectoryRaw(shim)) continue;
                std::wstring reparseAt;
                if (HasReparsePointOnSelfOrAncestor(shim, reparseAt)) continue;
                if (!EqualsI(CanonicalKey(GetParentDir(shim)), npmRootCanon)) continue;
                std::wstring resolvedShim = ResolveFinalPathCanonical(shim);
                if (resolvedShim.empty() || !EqualsI(CanonicalKey(GetParentDir(resolvedShim)), npmRootCanon)) continue;
                info.extraPaths.push_back(shim);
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

struct ParsedVersionTokens {
    std::vector<unsigned long long> nums;
    bool preRelease = false;
    bool valid = false;
};

ParsedVersionTokens ParseVersionTokens(std::wstring_view raw) {
    ParsedVersionTokens out;
    std::wstring t = Trim(raw);
    if (t.empty()) return out;
    if (StartsWithI(t, L"app-")) {
        t = t.substr(4);
    } else if ((t[0] == L'v' || t[0] == L'V') && t.size() > 1 && std::iswdigit(t[1])) {
        t = t.substr(1);
    }

    size_t i = 0;
    while (i < t.size()) {
        if (t[i] == L'-' || t[i] == L'+') {
            if (out.nums.empty()) return out; // Unparseable if no numeric component before '-' / '+'
            out.preRelease = (t[i] == L'-');
            break;
        }
        if (std::iswdigit(t[i])) {
            unsigned long long n = 0;
            while (i < t.size() && std::iswdigit(t[i])) {
                unsigned digit = static_cast<unsigned>(t[i] - L'0');
                if (n > (std::numeric_limits<unsigned long long>::max() - digit) / 10ULL) {
                    out.nums.clear();
                    out.valid = false;
                    return out;
                }
                n = n * 10ULL + digit;
                ++i;
            }
            out.nums.push_back(n);
        } else {
            ++i;
        }
    }
    out.valid = !out.nums.empty();
    return out;
}

bool HasParseableVersion(const std::wstring& version) {
    return ParseVersionTokens(version).valid;
}

std::wstring FormatExplicitRegistryPath(const std::wstring& regPath, bool isWow32) {
    std::wstring clean = Trim(regPath);
    if (clean.empty()) return {};
    HKEY root = nullptr;
    std::wstring sub;
    if (!ParseRegistryPath(clean, root, sub)) return clean;
    sub = TrimTrailingSlash(NormalizeSlashes(sub));
    while (!sub.empty() && sub.front() == L'\\') sub.erase(sub.begin());

    if (root == HKEY_LOCAL_MACHINE && isWow32) {
        std::wstring low = ToLower(sub);
        if (StartsWithI(low, L"software\\") && !StartsWithI(low, L"software\\wow6432node\\") &&
            low.find(L"\\wow6432node\\") == std::wstring::npos) {
            sub = L"SOFTWARE\\WOW6432Node\\" + sub.substr(9);
        }
    }

    std::wstring hivePrefix;
    if (root == HKEY_LOCAL_MACHINE) hivePrefix = L"HKLM\\";
    else if (root == HKEY_CURRENT_USER) hivePrefix = L"HKCU\\";
    else if (root == HKEY_CLASSES_ROOT) hivePrefix = L"HKCR\\";
    else if (root == HKEY_USERS) hivePrefix = L"HKU\\";
    else return clean;
    return hivePrefix + sub;
}

int CompareVersionStrings(const std::wstring& a, const std::wstring& b) {
    ParsedVersionTokens pa = ParseVersionTokens(a);
    ParsedVersionTokens pb = ParseVersionTokens(b);
    size_t n = std::max(pa.nums.size(), pb.nums.size());
    for (size_t i = 0; i < n; ++i) {
        unsigned long long x = i < pa.nums.size() ? pa.nums[i] : 0;
        unsigned long long y = i < pb.nums.size() ? pb.nums[i] : 0;
        if (x != y) return x > y ? 1 : -1;
    }
    if (pa.preRelease != pb.preRelease) return pa.preRelease ? -1 : 1;
    return 0;
}

bool IsSafeDedicatedAppDir(const std::wstring& path) {
    std::wstring clean = TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(path))));
    if (clean.empty() || !IsFixedLocalPath(clean)) return false;
    // Reject traversal segments before canonicalization
    if (clean.find(L"\\..\\") != std::wstring::npos || EndsWithI(clean, L"\\..")) return false;
    DWORD fullLen = GetFullPathNameW(clean.c_str(), 0, nullptr, nullptr);
    if (fullLen > 0 && fullLen < 32768) {
        std::wstring full(fullLen, L'\0');
        DWORD written = GetFullPathNameW(clean.c_str(), fullLen, full.data(), nullptr);
        if (written > 0 && written < fullLen) {
            full.resize(written);
            clean = TrimTrailingSlash(NormalizeSlashes(full));
        }
    }

    std::wstring reparseAt;
    if (HasReparsePointOnSelfOrAncestor(clean, reparseAt)) return false;

    // Must not be a drive root (e.g. "C:") or shallow top-level dir like "C:\Users"
    std::wstring canon = CanonicalKey(clean);
    if (canon.size() <= 3) return false;

    std::wstring winDir = GetWindowsDir();
    if (!winDir.empty()) {
        std::wstring winCanon = CanonicalKey(winDir);
        if (canon == winCanon || StartsWithI(canon, winCanon + L"\\")) return false;
    }

    std::wstring sysRoot = GetSystemDriveRoot();
    std::wstring pf = GetEnvVar(L"ProgramFiles");
    std::wstring pf86 = GetEnvVar(L"ProgramFiles(x86)");
    std::wstring pd = GetKnownFolder(FOLDERID_ProgramData);
    std::wstring userProf = GetEnvVar(L"USERPROFILE");
    std::wstring usersRoot = userProf.empty() ? JoinPath(sysRoot, L"Users") : GetParentDir(userProf);
    std::wstring localApp = GetKnownFolder(FOLDERID_LocalAppData);
    std::wstring roaming = GetKnownFolder(FOLDERID_RoamingAppData);
    std::wstring npmRoot = roaming.empty() ? L"" : JoinPath(roaming, L"npm");
    std::wstring nodeMods = npmRoot.empty() ? L"" : JoinPath(npmRoot, L"node_modules");

    std::vector<std::wstring> forbidden = {
        JoinPath(sysRoot, L"Users"),
        usersRoot,
        usersRoot.empty() ? L"" : JoinPath(usersRoot, L"Public"),
        usersRoot.empty() ? L"" : JoinPath(usersRoot, L"Default"),
        pf,
        pf86,
        pf.empty() ? L"" : JoinPath(pf, L"Common Files"),
        pf86.empty() ? L"" : JoinPath(pf86, L"Common Files"),
        pf.empty() ? L"" : JoinPath(pf, L"WindowsApps"),
        pd,
        pd.empty() ? L"" : JoinPath(pd, L"Microsoft"),
        pd.empty() ? L"" : JoinPath(pd, L"Package Cache"),
        userProf,
        GetKnownFolder(FOLDERID_Desktop),
        GetKnownFolder(FOLDERID_Documents),
        GetKnownFolder(FOLDERID_Downloads),
        GetKnownFolder(FOLDERID_Pictures),
        GetKnownFolder(FOLDERID_Videos),
        GetKnownFolder(FOLDERID_Music),
        GetEnvVar(L"OneDrive"),
        userProf.empty() ? L"" : JoinPath(userProf, L"AppData"),
        localApp,
        localApp.empty() ? L"" : JoinPath(localApp, L"Microsoft"),
        localApp.empty() ? L"" : JoinPath(localApp, L"Package Cache"),
        localApp.empty() ? L"" : JoinPath(localApp, L"Programs"),
        localApp.empty() ? L"" : JoinPath(localApp, L"Packages"),
        roaming,
        roaming.empty() ? L"" : JoinPath(roaming, L"Microsoft"),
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
        CollectWin32AppsFromHive(HKEY_CURRENT_USER, false, true, cancelFlag, claimedLocations, report.apps,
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
                    std::wstring expReg = FormatExplicitRegistryPath(a.regPath, a.isWow32);
                    std::wstring expExisting = FormatExplicitRegistryPath(existing.regPath, existing.isWow32);
                    if (!expReg.empty() && !EqualsI(expReg, expExisting)) {
                        bool already = false;
                        for (const auto& er : existing.extraRegPaths) {
                            if (EqualsI(er, expReg)) { already = true; break; }
                        }
                        if (!already) existing.extraRegPaths.push_back(expReg);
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

ForcePreflightResult PreflightForceUninstall(
    const InstalledAppInfo& app,
    const std::vector<InstalledAppInfo>& fullInventory,
    const ForceUninstallHooks* hooks) {
    ForcePreflightResult pf;

    auto isSelf = [&](const InstalledAppInfo& other) -> bool {
        if (&other == &app) return true;
        if (!app.uniqueId.empty() && !other.uniqueId.empty()) {
            return EqualsI(app.uniqueId, other.uniqueId);
        }
        if (app.uniqueId.empty() && other.uniqueId.empty()) {
            return other.source == app.source &&
                   EqualsI(other.displayName, app.displayName) &&
                   EqualsI(other.displayVersion, app.displayVersion) &&
                   EqualsI(other.packageId, app.packageId) &&
                   CanonicalKey(other.installLocation) == CanonicalKey(app.installLocation) &&
                   EqualsI(other.regPath, app.regPath);
        }
        return false;
    };

    if (app.source == AppSourceKind::MsixAppx) {
        if (!IsSafePackageFullName(app.packageId)) {
            pf.hasUnsafePath = true;
            pf.reason = sysclean::i18n::Text(L"MSIX 包完整标识为空或包含非法字符，无法调用系统包管理器");
            return pf;
        }
        for (const auto& other : fullInventory) {
            if (isSelf(other)) continue;
            if (other.source == AppSourceKind::MsixAppx && !other.packageId.empty() &&
                EqualsI(other.packageId, app.packageId)) {
                pf.hasPathConflict = true;
                pf.conflictAppId = other.displayName;
                pf.conflictTarget = other.packageId;
                pf.reason = sysclean::i18n::Text(L"发现重复的 MSIX 包盘点项「") + other.displayName + sysclean::i18n::Text(L"」，已中止以免误操作");
                return pf;
            }
        }
        pf.safe = true;
        return pf;
    }

    if (app.source == AppSourceKind::Win32Msi && !app.uniqueId.empty()) {
        auto normalizePathSet = [](const std::vector<std::wstring>& paths) {
            std::vector<std::wstring> out;
            out.reserve(paths.size());
            for (const auto& p : paths) {
                if (p.empty()) continue;
                std::wstring clean = TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(p))));
                if (!clean.empty()) out.push_back(CanonicalKey(clean));
            }
            std::sort(out.begin(), out.end());
            out.erase(std::unique(out.begin(), out.end()), out.end());
            return out;
        };
        auto regKeyOrRaw = [](const std::wstring& r, bool wow32) {
            if (Trim(r).empty()) return std::wstring{};
            std::wstring nr = NormalizeRegKeyForCompare(r, wow32);
            return nr.empty() ? ToLower(Trim(r)) : nr;
        };
        auto normalizeRegSet = [&](const std::vector<std::wstring>& regs, bool wow32) {
            std::vector<std::wstring> out;
            out.reserve(regs.size());
            for (const auto& r : regs) {
                std::wstring k = regKeyOrRaw(r, wow32);
                if (!k.empty()) out.push_back(std::move(k));
            }
            std::sort(out.begin(), out.end());
            out.erase(std::unique(out.begin(), out.end()), out.end());
            return out;
        };

        std::wstring appLocKey = app.installLocation.empty()
                                     ? L""
                                     : CanonicalKey(TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(app.installLocation)))));
        std::wstring appRegKey = regKeyOrRaw(app.regPath, app.isWow32);
        std::vector<std::wstring> appExtraPaths = normalizePathSet(app.extraPaths);
        std::vector<std::wstring> appExtraRegs = normalizeRegSet(app.extraRegPaths, app.isWow32);

        for (const auto& other : fullInventory) {
            if (&other == &app) continue;
            if (other.uniqueId.empty() || !EqualsI(app.uniqueId, other.uniqueId)) continue;

            std::wstring otherLocKey = other.installLocation.empty()
                                           ? L""
                                           : CanonicalKey(TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(other.installLocation)))));
            std::wstring otherRegKey = regKeyOrRaw(other.regPath, other.isWow32);
            bool verMismatch = !EqualsI(Trim(other.displayVersion), Trim(app.displayVersion));
            bool locMismatch = (otherLocKey != appLocKey);
            bool regMismatch = (otherRegKey != appRegKey);
            bool extraPathMismatch = (normalizePathSet(other.extraPaths) != appExtraPaths);
            bool extraRegMismatch = (normalizeRegSet(other.extraRegPaths, other.isWow32) != appExtraRegs);

            if (other.source != app.source || verMismatch || locMismatch || regMismatch ||
                extraPathMismatch || extraRegMismatch) {
                pf.hasPathConflict = locMismatch || extraPathMismatch;
                pf.hasRegistryConflict = regMismatch || extraRegMismatch;
                pf.hasUnsafePath = (!pf.hasPathConflict && !pf.hasRegistryConflict);
                pf.conflictAppId = other.displayName;
                pf.conflictTarget = other.uniqueId;
                pf.reason = sysclean::i18n::Text(L"实时盘点显示同 ID 的 Win32 应用条目已变更（版本/安装目录/卸载键或附加目标不一致），已拒绝陈旧卸载目标");
                return pf;
            }
        }
    }

    if (app.installLocation.empty() && app.regPath.empty() && app.extraPaths.empty() && app.extraRegPaths.empty()) {
        pf.hasUnsafePath = true;
        pf.reason = sysclean::i18n::Text(L"缺少可清理的安装路径或卸载注册表项");
        return pf;
    }

    std::vector<std::wstring> myCanonPaths;
    auto validateAndCollectPath = [&](const std::wstring& raw, bool expectDir) -> bool {
        if (raw.empty()) return true;
        std::wstring reason;
        bool isRep = false;
        if (!IsSafeTargetPath(raw, expectDir, hooks, reason, isRep)) {
            pf.hasReparseConflict = isRep;
            pf.hasUnsafePath = !isRep;
            pf.conflictTarget = raw;
            pf.reason = reason;
            return false;
        }
        std::wstring clean = TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(raw))));
        myCanonPaths.push_back(CanonicalKey(clean));
        std::wstring resolved = ResolveFinalPathCanonical(clean);
        if (!resolved.empty() && resolved != myCanonPaths.back()) {
            myCanonPaths.push_back(resolved);
        }
        return true;
    };

    if (!validateAndCollectPath(app.installLocation, !app.isSingleFileTarget)) return pf;
    for (const auto& extra : app.extraPaths) {
        if (!validateAndCollectPath(extra, IsDirectoryRaw(extra))) return pf;
    }

    std::vector<std::wstring> myRegs;
    auto validateAndCollectReg = [&](const std::wstring& rawReg) -> bool {
        if (rawReg.empty()) return true;
        std::wstring exp = FormatExplicitRegistryPath(rawReg, app.isWow32);
        std::wstring reason;
        if (!IsSafeUninstallRegistryPath(exp, reason)) {
            pf.hasUnsafePath = true;
            pf.conflictTarget = exp;
            pf.reason = reason;
            return false;
        }
        std::wstring norm = NormalizeRegKeyForCompare(exp, app.isWow32);
        if (norm.empty()) {
            pf.hasUnsafePath = true;
            pf.conflictTarget = rawReg;
            pf.reason = sysclean::i18n::Text(L"无法解析注册表路径: ") + rawReg;
            return false;
        }
        myRegs.push_back(norm);
        return true;
    };

    if (!validateAndCollectReg(app.regPath)) return pf;
    for (const auto& er : app.extraRegPaths) {
        if (!validateAndCollectReg(er)) return pf;
    }

    std::vector<std::wstring> allOtherCanonPaths;
    for (const auto& other : fullInventory) {
        if (isSelf(other)) continue;

        std::vector<std::wstring> otherPaths;
        auto pushOtherPath = [&](const std::wstring& raw) {
            if (raw.empty()) return;
            std::wstring clean = TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(raw))));
            if (!IsFixedLocalPath(clean)) return;
            std::wstring ck = CanonicalKey(clean);
            otherPaths.push_back(ck);
            allOtherCanonPaths.push_back(ck);
            std::wstring res = ResolveFinalPathCanonical(clean);
            if (!res.empty() && res != ck) {
                otherPaths.push_back(res);
                allOtherCanonPaths.push_back(res);
            }
        };

        pushOtherPath(other.installLocation);
        for (const auto& ox : other.extraPaths) pushOtherPath(ox);

        for (const auto& mp : myCanonPaths) {
            for (const auto& op : otherPaths) {
                std::wstring rel;
                if (PathsConflict(mp, op, rel)) {
                    pf.hasPathConflict = true;
                    pf.conflictAppId = other.displayName;
                    pf.conflictTarget = op;
                    pf.reason = rel + sysclean::i18n::Text(L"：与「") + other.displayName + L"」(" + op + sysclean::i18n::Text(L") 冲突");
                    return pf;
                }
            }
        }

        if (other.source != AppSourceKind::MsixAppx && !myRegs.empty()) {
            std::vector<std::wstring> otherRegs;
            auto pushOtherReg = [&](const std::wstring& r) {
                std::wstring nr = NormalizeRegKeyForCompare(r, other.isWow32);
                if (!nr.empty()) otherRegs.push_back(nr);
            };
            pushOtherReg(other.regPath);
            for (const auto& oer : other.extraRegPaths) pushOtherReg(oer);

            for (const auto& mr : myRegs) {
                for (const auto& orReg : otherRegs) {
                    if (RegistryPathsOverlap(mr, orReg)) {
                        pf.hasRegistryConflict = true;
                        pf.conflictAppId = other.displayName;
                        pf.conflictTarget = orReg;
                        pf.reason = sysclean::i18n::Text(L"卸载注册表项与「") + other.displayName + sysclean::i18n::Text(L"」重叠: ") + orReg;
                        return pf;
                    }
                }
            }
        }
    }

    std::wstring nestedReason;
    if (!app.installLocation.empty() && !app.isSingleFileTarget &&
        CheckNestedReparsePointConflict(app.installLocation, allOtherCanonPaths, nestedReason)) {
        pf.hasReparseConflict = true;
        pf.conflictTarget = app.installLocation;
        pf.reason = nestedReason;
        return pf;
    }
    for (const auto& extra : app.extraPaths) {
        if (!extra.empty() && IsDirectoryRaw(extra) &&
            CheckNestedReparsePointConflict(extra, allOtherCanonPaths, nestedReason)) {
            pf.hasReparseConflict = true;
            pf.conflictTarget = extra;
            pf.reason = nestedReason;
            return pf;
        }
    }

    pf.safe = true;
    return pf;
}

BatchOldVersionPlan PlanBatchVersionsOnly(const std::vector<InstalledAppInfo>& familyMembers) {
    BatchOldVersionPlan plan;
    if (familyMembers.empty()) return plan;
    plan.familyKey = familyMembers[0].familyKey;
    plan.roles.assign(familyMembers.size(), VersionRole::Unknown);

    for (const auto& m : familyMembers) {
        if (!HasParseableVersion(m.displayVersion)) continue;
        if (!plan.hasKnownNewest || CompareVersionStrings(m.displayVersion, plan.newestVersion) > 0) {
            plan.newestVersion = m.displayVersion;
            plan.hasKnownNewest = true;
        }
    }

    size_t primaryNewestIdx = static_cast<size_t>(-1);
    if (plan.hasKnownNewest) {
        for (size_t i = 0; i < familyMembers.size(); ++i) {
            if (!HasParseableVersion(familyMembers[i].displayVersion)) continue;
            if (CompareVersionStrings(familyMembers[i].displayVersion, plan.newestVersion) == 0) {
                if (primaryNewestIdx == static_cast<size_t>(-1) ||
                    (familyMembers[primaryNewestIdx].source == AppSourceKind::OrphanVersion &&
                     familyMembers[i].source != AppSourceKind::OrphanVersion)) {
                    primaryNewestIdx = i;
                }
            }
        }
    }

    for (size_t i = 0; i < familyMembers.size(); ++i) {
        const auto& m = familyMembers[i];
        if (!HasParseableVersion(m.displayVersion) || !plan.hasKnownNewest) {
            plan.roles[i] = VersionRole::Unknown;
            plan.guardedIndices.push_back(i);
            plan.skippedIndices.push_back({i, m.displayName + sysclean::i18n::Text(L": 版本号未知，受保护不自动清理")});
            continue;
        }

        int cmp = CompareVersionStrings(m.displayVersion, plan.newestVersion);
        if (cmp >= 0) {
            if (i == primaryNewestIdx) {
                plan.roles[i] = VersionRole::Newest;
                plan.guardedIndices.push_back(i);
            } else {
                plan.roles[i] = VersionRole::TiedNewest;
                plan.guardedIndices.push_back(i);
                plan.skippedIndices.push_back({i, m.displayName + L" (v" + m.displayVersion + sysclean::i18n::Text(L"): 与最新版版本并列，受保护不自动清理")});
            }
            continue;
        }

        plan.roles[i] = VersionRole::Older;
        plan.cleanableIndices.push_back(i);
    }
    return plan;
}

BatchOldVersionPlan PlanBatchOldVersionCleanup(
    const std::vector<InstalledAppInfo>& familyMembers,
    const std::vector<InstalledAppInfo>& fullInventory,
    const ForceUninstallHooks* hooks) {
    BatchOldVersionPlan plan = PlanBatchVersionsOnly(familyMembers);
    if (plan.cleanableIndices.empty()) return plan;

    std::vector<size_t> safeIndices;
    safeIndices.reserve(plan.cleanableIndices.size());
    for (size_t idx : plan.cleanableIndices) {
        const auto& m = familyMembers[idx];
        ForcePreflightResult pf = PreflightForceUninstall(m, fullInventory, hooks);
        if (!pf.safe) {
            plan.skippedIndices.push_back({idx, m.displayName + L" (v" + m.displayVersion + L"): " + pf.reason});
        } else {
            safeIndices.push_back(idx);
        }
    }
    plan.cleanableIndices = std::move(safeIndices);
    return plan;
}

BatchLiveValidationResult ValidateBatchTargetInLiveInventory(
    const InstalledAppInfo& target,
    const std::vector<InstalledAppInfo>& plannedBatchTargets,
    const std::vector<InstalledAppInfo>& liveInventory) {
    BatchLiveValidationResult out;
    if (!HasParseableVersion(target.displayVersion)) {
        out.reason = sysclean::i18n::Text(L"目标版本号未知，受保护跳过");
        return out;
    }

    auto matchesIdentity = [](const InstalledAppInfo& a, const InstalledAppInfo& b) -> bool {
        if (!a.uniqueId.empty() && !b.uniqueId.empty()) {
            return EqualsI(a.uniqueId, b.uniqueId);
        }
        return a.source == b.source &&
               EqualsI(a.displayName, b.displayName) &&
               EqualsI(a.displayVersion, b.displayVersion) &&
               CanonicalKey(a.installLocation) == CanonicalKey(b.installLocation) &&
               EqualsI(a.regPath, b.regPath);
    };

    if (target.source == AppSourceKind::Win32Msi) {
        const InstalledAppInfo* liveSelf = nullptr;
        for (const auto& entry : liveInventory) {
            if (!target.uniqueId.empty() && !entry.uniqueId.empty()) {
                if (EqualsI(target.uniqueId, entry.uniqueId)) {
                    liveSelf = &entry;
                    break;
                }
            } else if (matchesIdentity(target, entry)) {
                liveSelf = &entry;
                break;
            }
        }
        if (!liveSelf) {
            out.reason = sysclean::i18n::Text(L"实时盘点中未找到该 Win32 条目（可能已被卸载或替换），已跳过");
            return out;
        }
        if (!EqualsI(liveSelf->displayVersion, target.displayVersion) ||
            CanonicalKey(liveSelf->installLocation) != CanonicalKey(target.installLocation) ||
            NormalizeRegKeyForCompare(liveSelf->regPath, liveSelf->isWow32) !=
                NormalizeRegKeyForCompare(target.regPath, target.isWow32)) {
            out.reason = sysclean::i18n::Text(L"实时盘点显示该 Win32 条目的版本或安装路径已变更，已跳过陈旧条目");
            return out;
        }
    }

    bool hasNewerRetained = false;
    for (const auto& entry : liveInventory) {
        if (entry.familyKey != target.familyKey) continue;
        bool inBatch = false;
        for (const auto& b : plannedBatchTargets) {
            if (matchesIdentity(entry, b)) {
                inBatch = true;
                break;
            }
        }
        if (inBatch) continue;
        if (!HasParseableVersion(entry.displayVersion)) continue;
        if (CompareVersionStrings(entry.displayVersion, target.displayVersion) > 0) {
            hasNewerRetained = true;
            break;
        }
    }

    if (!hasNewerRetained) {
        out.reason = sysclean::i18n::Text(L"实时盘点中已无更的新保留版本，当前版本不再满足旧版清理条件，已保护跳过");
        return out;
    }

    out.valid = true;
    return out;
}

OfficialUninstallResult RunOfficialUninstall(
    const InstalledAppInfo& app,
    std::atomic<bool>& cancelFlag,
    const ForceUninstallHooks* hooks) {
    OfficialUninstallResult res;
    if (app.source == AppSourceKind::MsixAppx) {
        uint32_t timeoutMs = hooks ? hooks->msixTimeoutMs : 30000;
        MsixCommandOutcome msix = RunSystemMsixRemove(app, timeoutMs, cancelFlag, hooks);
        res.launched = msix.launched;
        res.exitCode = msix.exitCode;
        res.timedOut = msix.timedOut;
        res.cancelled = msix.cancelled;
        res.stillPresent = msix.stillPresentAfter;
        if (!msix.launched) {
            res.message = msix.errorMessage.empty() ? sysclean::i18n::Text(L"无法启动系统包管理卸载命令") : msix.errorMessage;
        } else if (msix.cancelled) {
            res.message = sysclean::i18n::Text(L"MSIX 官方卸载已取消");
        } else if (msix.timedOut) {
            res.message = msix.errorMessage;
        } else if (msix.exitCode == 0 && !msix.stillPresentAfter) {
            res.message = sysclean::i18n::Text(L"MSIX 官方卸载已完成并通过 Get-AppxPackage 校验移除");
        } else {
            res.message = msix.errorMessage.empty()
                              ? (sysclean::i18n::Text(L"MSIX 官方卸载或校验失败（退出码 ") + std::to_wstring(msix.exitCode) + L"）")
                              : msix.errorMessage;
        }
        return res;
    }

    std::wstring cmd = ExpandEnv(Trim(app.uninstallCommand));
    std::wstring appNameForCreate;
    if (app.source == AppSourceKind::CliPackage) {
        if (!IsValidNpmPackageName(app.packageId)) {
            res.launched = false;
            res.stillPresent = CheckAppStillPresent(app);
            res.message = sysclean::i18n::Text(L"npm 包名称包含非法字符，已拒绝执行官方卸载");
            return res;
        }
        std::wstring roaming = GetKnownFolder(FOLDERID_RoamingAppData);
        std::wstring npmRoot = roaming.empty() ? L"" : JoinPath(roaming, L"npm");
        std::wstring reparseAt;
        if (!NpmPackageDirectoryMatches(npmRoot, app.packageId, app.installLocation) ||
            !IsDirectoryRaw(app.installLocation) ||
            HasReparsePointOnSelfOrAncestor(app.installLocation, reparseAt)) {
            res.stillPresent = true;
            res.message = sysclean::i18n::Text(L"npm 包目录与包名不匹配或路径不安全，已拒绝执行官方卸载");
            return res;
        }
        std::wstring manifest = JoinPath(app.installLocation, L"package.json");
        WIN32_FILE_ATTRIBUTE_DATA manifestData = {};
        if (!GetFileAttributesExW(ToLongPath(manifest).c_str(), GetFileExInfoStandard, &manifestData) ||
            (manifestData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || IsReparsePoint(manifestData.dwFileAttributes) ||
            CombineFileSize(manifestData.nFileSizeHigh, manifestData.nFileSizeLow) > 2ULL * 1024 * 1024) {
            res.stillPresent = true;
            res.message = sysclean::i18n::Text(L"npm 包清单不可用，已拒绝执行官方卸载");
            return res;
        }
        std::ifstream manifestStream(manifest.c_str(), std::ios::binary);
        std::string manifestContent(static_cast<size_t>(CombineFileSize(manifestData.nFileSizeHigh, manifestData.nFileSizeLow)), '\0');
        if (manifestStream) manifestStream.read(manifestContent.data(), static_cast<std::streamsize>(manifestContent.size()));
        bool manifestMatches = false;
        try {
            manifestMatches = manifestStream && EqualsI(Utf8ToWide(ExtractJsonStringField(manifestContent, "name")), app.packageId);
        } catch (...) {}
        if (!manifestMatches) {
            res.stillPresent = true;
            res.message = sysclean::i18n::Text(L"npm 包清单与包名不匹配，已拒绝执行官方卸载");
            return res;
        }
        std::wstring cmdExe = ResolveSystemBinaryPath(L"cmd.exe");
        // npm.cmd may be user-controlled. Launch only with the limited token below.
        std::wstring npmCmd;
        std::vector<std::wstring> npmDirs = {
            JoinPath(GetKnownFolder(FOLDERID_ProgramFiles), L"nodejs"),
            JoinPath(GetKnownFolder(FOLDERID_ProgramFilesX86), L"nodejs"),
            npmRoot
        };
        for (const auto& dir : npmDirs) {
            if (!IsFixedLocalPath(dir) || HasReparsePointOnSelfOrAncestor(dir, reparseAt)) continue;
            std::wstring candidate = JoinPath(dir, L"npm.cmd");
            DWORD attrs = GetFileAttributesW(ToLongPath(candidate).c_str());
            if (attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY) && !IsReparsePoint(attrs)) {
                npmCmd = candidate;
                break;
            }
        }
        if (cmdExe.empty() || npmCmd.empty() || npmCmd.find_first_of(L"%!") != std::wstring::npos ||
            npmRoot.find_first_of(L"%!") != std::wstring::npos) {
            res.launched = false;
            res.stillPresent = CheckAppStillPresent(app);
            res.message = sysclean::i18n::Text(L"未在受信任目录找到系统 cmd.exe 或 npm.cmd，建议使用“强力删除”");
            return res;
        }
        appNameForCreate = cmdExe;
        cmd = L"\"" + cmdExe + L"\" /d /v:off /c \"\"" + npmCmd + L"\" --prefix \"" + npmRoot +
              L"\" uninstall --global -- " + app.packageId + L"\"";
    } else if (cmd.empty()) {
        res.launched = false;
        res.stillPresent = CheckAppStillPresent(app);
        res.message = sysclean::i18n::Text(L"该条目缺少官方卸载程序，建议直接使用“强力删除”");
        return res;
    }

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    LPCWSTR appNamePtr = appNameForCreate.empty() ? nullptr : appNameForCreate.c_str();
    BOOL created = FALSE;
    DWORD launchError = ERROR_SUCCESS;
    if (app.source == AppSourceKind::CliPackage) {
        HANDLE currentToken = nullptr;
        HANDLE linkedToken = nullptr;
        TOKEN_ELEVATION elevation = {};
        DWORD bytes = 0;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &currentToken) &&
            GetTokenInformation(currentToken, TokenElevation, &elevation, sizeof(elevation), &bytes)) {
            if (!elevation.TokenIsElevated) {
                created = CreateProcessW(appNamePtr, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi);
                if (!created) launchError = GetLastError();
            } else {
                TOKEN_LINKED_TOKEN linked = {};
                if (GetTokenInformation(currentToken, TokenLinkedToken, &linked, sizeof(linked), &bytes)) {
                    linkedToken = linked.LinkedToken;
                    TOKEN_ELEVATION limited = {};
                    DWORD currentSize = 0, linkedSize = 0;
                    GetTokenInformation(currentToken, TokenUser, nullptr, 0, &currentSize);
                    GetTokenInformation(linkedToken, TokenUser, nullptr, 0, &linkedSize);
                    std::vector<BYTE> currentUser(currentSize), linkedUser(linkedSize);
                    if (currentSize && linkedSize &&
                        GetTokenInformation(currentToken, TokenUser, currentUser.data(), currentSize, &bytes) &&
                        GetTokenInformation(linkedToken, TokenUser, linkedUser.data(), linkedSize, &bytes) &&
                        EqualSid(reinterpret_cast<TOKEN_USER*>(currentUser.data())->User.Sid,
                                 reinterpret_cast<TOKEN_USER*>(linkedUser.data())->User.Sid) &&
                        GetTokenInformation(linkedToken, TokenElevation, &limited, sizeof(limited), &bytes) &&
                        !limited.TokenIsElevated) {
                        created = CreateProcessWithTokenW(linkedToken, 0, appNamePtr, cmd.data(), 0, nullptr, nullptr, &si, &pi);
                        if (!created) launchError = GetLastError();
                    }
                }
            }
        }
        if (linkedToken) CloseHandle(linkedToken);
        if (currentToken) CloseHandle(currentToken);
        if (!created && launchError == ERROR_SUCCESS) launchError = ERROR_ACCESS_DENIED;
    } else {
        created = CreateProcessW(appNamePtr, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi);
        if (!created) launchError = GetLastError();
    }
    if (!created) {
        DWORD err = launchError;
        res.launched = false;
        res.stillPresent = CheckAppStillPresent(app);
        res.message = sysclean::i18n::Text(L"无法启动官方卸载程序，错误码 ") + std::to_wstring(err);
        return res;
    }

    res.launched = true;
    bool waitFailed = false;
    DWORD waitErr = 0;
    while (true) {
        DWORD wait = WaitForSingleObject(pi.hProcess, 200);
        if (wait == WAIT_OBJECT_0) break;
        if (wait == WAIT_FAILED) {
            waitFailed = true;
            waitErr = GetLastError();
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 1500);
            break;
        }
        if (cancelFlag.load(std::memory_order_relaxed)) {
            res.cancelled = true;
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 1500);
            break;
        }
    }
    DWORD exitCode = 0;
    bool gotExit = (GetExitCodeProcess(pi.hProcess, &exitCode) != FALSE);
    res.exitCode = gotExit ? exitCode : static_cast<uint32_t>(-1);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    if (res.cancelled) {
        res.stillPresent = CheckAppStillPresent(app);
        res.message = sysclean::i18n::Text(L"官方卸载已取消");
        return res;
    }
    if (waitFailed || !gotExit) {
        res.stillPresent = CheckAppStillPresent(app);
        res.message = waitFailed
                          ? (sysclean::i18n::Text(L"等待官方卸载进程失败，错误码 ") + std::to_wstring(waitErr))
                          : sysclean::i18n::Text(L"无法读取官方卸载进程退出码");
        return res;
    }

    // Wait up to 1.5s for async stub uninstallers to finish cleanup
    for (int i = 0; i < 6 && !cancelFlag.load(); ++i) {
        if (!CheckAppStillPresent(app)) break;
        Sleep(250);
    }
    res.stillPresent = CheckAppStillPresent(app);
    if (!res.stillPresent && exitCode == 0) {
        res.message = sysclean::i18n::Text(L"官方卸载已完成");
    } else if (res.stillPresent) {
        res.message = sysclean::i18n::Text(L"官方卸载退出码 ") + std::to_wstring(exitCode) + sysclean::i18n::Text(L"，但程序目录或注册表条目仍存在");
    } else {
        res.message = sysclean::i18n::Text(L"官方卸载已退出（代码 ") + std::to_wstring(exitCode) + L"）";
    }
    return res;
}

ForceRemoveResult ForceManualUninstallApp(
    const InstalledAppInfo& app,
    const std::wstring& backupDir,
    std::atomic<bool>& cancelFlag) {
    if (app.uniqueId.empty()) {
        ForceRemoveResult res;
        res.abortedByPreflight = true;
        res.conflictReason = sysclean::i18n::Text(L"缺少有效的应用唯一标识，无法通过实时盘点安全核验目标");
        res.message = sysclean::i18n::Text(L"安全预检未通过，已跳过清理: ") + res.conflictReason;
        return res;
    }
    AppInventoryReport inv = ScanAllInstalledApps(cancelFlag);
    return ForceManualUninstallApp(app, backupDir, inv.apps, cancelFlag, nullptr);
}

ForceRemoveResult ForceManualUninstallApp(
    const InstalledAppInfo& app,
    const std::wstring& backupDir,
    const std::vector<InstalledAppInfo>& fullInventory,
    std::atomic<bool>& cancelFlag,
    const ForceUninstallHooks* hooks) {
    ForceRemoveResult res;
    ComGuard com(COINIT_APARTMENTTHREADED);

    if (cancelFlag.load(std::memory_order_relaxed)) {
        res.cancelled = true;
        res.message = sysclean::i18n::Text(L"操作已取消");
        return res;
    }

    // The UI uses this overload directly after refreshing the inventory.
    if (!app.uniqueId.empty() && std::none_of(fullInventory.begin(), fullInventory.end(),
            [&](const InstalledAppInfo& entry) {
                return entry.source == app.source && EqualsI(entry.uniqueId, app.uniqueId);
            })) {
        res.abortedByPreflight = true;
        res.conflictReason = sysclean::i18n::Text(L"实时盘点中已找不到该应用，请重新扫描");
        res.message = res.conflictReason;
        return res;
    }

    // Step 1: Full inventory preflight & safety validation BEFORE any side effects
    ForcePreflightResult pf = PreflightForceUninstall(app, fullInventory, hooks);
    if (!pf.safe) {
        res.abortedByPreflight = true;
        res.conflictReason = pf.reason;
        res.message = sysclean::i18n::Text(L"安全预检未通过，已跳过清理: ") + pf.reason;
        return res;
    }

    // Step 2: MSIX uses ONLY system package management; never manually touch WindowsApps/data/registry
    if (app.source == AppSourceKind::MsixAppx) {
        uint32_t timeoutMs = hooks ? hooks->msixTimeoutMs : 30000;
        MsixCommandOutcome msix = RunSystemMsixRemove(app, timeoutMs, cancelFlag, hooks);
        res.cancelled = msix.cancelled;
        res.timedOut = msix.timedOut;
        res.succeeded = msix.launched && !msix.cancelled && !msix.timedOut &&
                        msix.exitCode == 0 && !msix.stillPresentAfter;
        if (res.succeeded) {
            res.message = sysclean::i18n::Text(L"MSIX 包已通过系统包管理器卸载并经 Get-AppxPackage 校验移除（未手动触碰共享用户数据与 WindowsApps）");
        } else if (!msix.errorMessage.empty()) {
            res.message = msix.errorMessage;
        } else {
            res.message = sysclean::i18n::Text(L"MSIX 卸载或校验失败（退出码 ") + std::to_wstring(msix.exitCode) + L"）";
        }
        return res;
    }

    ProtectionPolicy protection;
    std::wstring policyError;
    auto blocked=[&](const std::wstring& path){
        return !path.empty() && protection.Blocks(path,IsDirectoryRaw(path));
    };
    if(!protection.Load(policyError)||blocked(app.installLocation)||
       std::any_of(app.extraPaths.begin(),app.extraPaths.end(),blocked)){
        res.abortedByPreflight=true;
        res.message=policyError.empty()?sysclean::i18n::Text(L"白名单保护了安装目录或附加路径，跳过整个应用"):policyError;
        res.conflictReason=res.message;
        return res;
    }

    // Step 3: Complete registry backup BEFORE process termination or any deletion
    {
        std::vector<CleanItem> bkpItems;
        auto pushRegBackup = [&](const std::wstring& rawReg) {
            if (rawReg.empty()) return;
            CleanItem ci;
            ci.path = FormatExplicitRegistryPath(rawReg, app.isWow32);
            ci.actionKind = ItemActionKind::DeleteRegistryKey;
            bkpItems.push_back(std::move(ci));
        };
        pushRegBackup(app.regPath);
        for (const auto& er : app.extraRegPaths) {
            pushRegBackup(er);
        }
        if (!bkpItems.empty()) {
            res.regBackupAttempted = true;
            std::wstring bkpErr;
            bool ok = false;
            if (hooks && hooks->exportRegistryBackup) {
                ok = hooks->exportRegistryBackup(bkpItems, backupDir, res.regBackupFile, bkpErr);
            } else {
                ok = scanners::ExportRegistryBackup(bkpItems, backupDir, res.regBackupFile, bkpErr);
            }

            bool backupFileValid = ok && !res.regBackupFile.empty();
            if (backupFileValid && !(hooks && hooks->skipRealMutations)) {
                WIN32_FILE_ATTRIBUTE_DATA fad = {};
                if (!GetFileAttributesExW(ToLongPath(res.regBackupFile).c_str(), GetFileExInfoStandard, &fad) ||
                    CombineFileSize(fad.nFileSizeHigh, fad.nFileSizeLow) <= 2) {
                    backupFileValid = false;
                    if (bkpErr.empty()) bkpErr = sysclean::i18n::Text(L"生成的 .reg 备份文件为空或不可读取");
                }
            }

            if (!backupFileValid) {
                res.abortedByBackup = true;
                res.regBackupSucceeded = false;
                res.regBackupFile.clear();
                res.succeeded = false;
                res.message = sysclean::i18n::Text(L"注册表备份失败，已安全中止（未终止进程或删除任何文件）") +
                              (bkpErr.empty() ? L"" : (L": " + bkpErr));
                return res;
            }
            res.regBackupSucceeded = true;
        }
    }

    if (cancelFlag.load(std::memory_order_relaxed)) {
        res.cancelled = true;
        res.message = sysclean::i18n::Text(L"操作已取消（已完成注册表备份，未执行删除）");
        return res;
    }

    if (hooks && hooks->skipRealMutations) {
        res.succeeded = true;
        res.regKeyRemoved = !app.regPath.empty();
        res.message = sysclean::i18n::Text(L"预检与备份校验通过（测试模式未执行真实删除）");
        return res;
    }

    // Step 4: Terminate running processes holding files inside validated target
    if (!app.installLocation.empty() && PathExistsRaw(app.installLocation)) {
        res.processesTerminated = TerminateProcessesFromTarget(app.installLocation, app.isSingleFileTarget);
    }

    if (cancelFlag.load(std::memory_order_relaxed)) {
        res.cancelled = true;
        res.message = sysclean::i18n::Text(L"操作已取消");
        return res;
    }

    // Step 5: Delete validated target files/directories & extra paths
    bool targetCleanOrScheduled = true;
    if (app.isSingleFileTarget) {
        if (!app.installLocation.empty() && PathExistsRaw(app.installLocation)) {
            ClearReadOnlyAttributesRecursive(app.installLocation, cancelFlag);
            DeleteStats ds;
            if (DeleteSingleFileFast(app.installLocation, ds)) {
                res.filesRemoved += ds.filesDeleted;
                res.bytesReclaimed += ds.bytesDeleted;
            } else if (MoveFileExW(ToLongPath(app.installLocation).c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
                res.scheduledRebootDelete = true;
            } else {
                targetCleanOrScheduled = false;
            }
        }
    } else if (!app.installLocation.empty() && IsDirectoryRaw(app.installLocation)) {
        ClearReadOnlyAttributesRecursive(app.installLocation, cancelFlag);
        DeleteStats ds;
        DeleteDirectoryContentsFast(app.installLocation, cancelFlag, ds, true);
        res.filesRemoved += ds.filesDeleted;
        res.bytesReclaimed += ds.bytesDeleted;
        if (!cancelFlag.load(std::memory_order_relaxed) && IsDirectoryRaw(app.installLocation)) {
            bool targetSched = false;
            targetCleanOrScheduled=ScheduleDeleteRemainingOnReboot(app.installLocation, cancelFlag, targetSched);
            if (targetSched) res.scheduledRebootDelete = true;
            else targetCleanOrScheduled = false;
        }
    }

    bool extrasCleanOrScheduled = true;
    for (const auto& extra : app.extraPaths) {
        if (cancelFlag.load(std::memory_order_relaxed)) break;
        if (extra.empty() || !PathExistsRaw(extra)) continue;
        if (IsDirectoryRaw(extra)) {
            ClearReadOnlyAttributesRecursive(extra, cancelFlag);
            DeleteStats ds;
            DeleteDirectoryContentsFast(extra, cancelFlag, ds, true);
            res.filesRemoved += ds.filesDeleted;
            res.bytesReclaimed += ds.bytesDeleted;
            if (IsDirectoryRaw(extra)) {
                bool extraSched = false;
                if(!ScheduleDeleteRemainingOnReboot(extra,cancelFlag,extraSched))extrasCleanOrScheduled=false;
                if (extraSched) res.scheduledRebootDelete = true;
                else extrasCleanOrScheduled = false;
            }
        } else {
            ClearReadOnlyAttributesRecursive(extra, cancelFlag);
            DeleteStats ds;
            if (DeleteSingleFileFast(extra, ds)) {
                res.filesRemoved += ds.filesDeleted;
                res.bytesReclaimed += ds.bytesDeleted;
            } else if (MoveFileExW(ToLongPath(extra).c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
                res.scheduledRebootDelete = true;
            } else {
                extrasCleanOrScheduled = false;
            }
        }
    }

    // Step 6: Delete Uninstall registry key(s) respecting WOW64 view
    auto deleteOneRegKey = [&](const std::wstring& fullRegPath) -> bool {
        if (fullRegPath.empty()) return false;
        std::wstring explicitReg = FormatExplicitRegistryPath(fullRegPath, app.isWow32);
        HKEY root = nullptr;
        std::wstring sub;
        if (!ParseRegistryPath(explicitReg, root, sub)) return false;
        REGSAM wow = KEY_WOW64_64KEY;
        if (ToLower(explicitReg).find(L"\\wow6432node\\") == std::wstring::npos && app.isWow32) {
            wow = KEY_WOW64_32KEY;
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

    if (!cancelFlag.load(std::memory_order_relaxed) && !app.regPath.empty()) {
        res.regKeyRemoved = deleteOneRegKey(app.regPath);
    }
    bool extraRegsRemoved = true;
    for (const auto& er : app.extraRegPaths) {
        if (cancelFlag.load(std::memory_order_relaxed)) break;
        if (!er.empty() && !deleteOneRegKey(er)) extraRegsRemoved = false;
    }

    // Step 7: Clean orphaned Desktop & Start Menu shortcuts pointing into target
    if (!cancelFlag.load(std::memory_order_relaxed) && !app.installLocation.empty()) {
        std::wstring prefixKey = CanonicalKey(app.installLocation);
        if (!app.isSingleFileTarget && !prefixKey.empty() && prefixKey.back() != L'\\') {
            prefixKey.push_back(L'\\');
        }
        for (const auto& scDir : {GetKnownFolder(FOLDERID_Desktop), GetKnownFolder(FOLDERID_PublicDesktop),
                                  GetKnownFolder(FOLDERID_Programs), GetKnownFolder(FOLDERID_CommonPrograms)}) {
            RemoveMatchingShortcutsInDir(scDir, prefixKey, app.isSingleFileTarget, 0, res.shortcutsRemoved, protection);
        }
    }

    if (cancelFlag.load(std::memory_order_relaxed)) {
        res.cancelled = true;
        res.succeeded = false;
        res.message = sysclean::i18n::Text(L"操作已取消，部分项可能未完成清理");
        return res;
    }

    bool targetGone = app.installLocation.empty() || !PathExistsRaw(app.installLocation);
    bool regsGone = (app.regPath.empty() || res.regKeyRemoved) && extraRegsRemoved;
    res.succeeded = (targetGone || (targetCleanOrScheduled && res.scheduledRebootDelete)) &&
                    extrasCleanOrScheduled && regsGone;
    if (res.succeeded && res.scheduledRebootDelete) {
        res.message = sysclean::i18n::Text(L"已清理大部分文件，剩余被锁定组件已计划重启后自动删除");
    } else if (res.succeeded) {
        res.message = sysclean::i18n::Text(L"强力删除完成：移除 ") + std::to_wstring(res.filesRemoved) + sysclean::i18n::Text(L" 个文件、释放 ") +
                      FormatBytes(res.bytesReclaimed) + sysclean::i18n::Text(L"，清理快捷方式 ") + std::to_wstring(res.shortcutsRemoved) + sysclean::i18n::Text(L" 个");
    } else if (res.scheduledRebootDelete && (!regsGone || !extrasCleanOrScheduled)) {
        res.message = sysclean::i18n::Text(L"强力删除未完全成功：部分锁定文件已计划重启删除，但仍有附加路径或注册表项未能移除");
    } else {
        res.message = sysclean::i18n::Text(L"强力删除未完全成功，仍有目标文件或注册表项未能移除");
    }
    return res;
}

ScanReport ScanPostUninstallResidue(const InstalledAppInfo& app, std::atomic<bool>& cancelFlag) {
    ScanReport rep;
    if (app.source == AppSourceKind::MsixAppx) {
        return rep;
    }
    std::wstring familyRaw = app.familyKey.empty() ? app.displayName : app.familyKey;
    for (const wchar_t* prefix : {L"win32:", L"cli:", L"runner:", L"msix:"}) {
        if (StartsWithI(familyRaw, prefix)) {
            familyRaw = familyRaw.substr(wcslen(prefix));
            break;
        }
    }
    std::wstring token = NormalizeAppToken(familyRaw);
    if (token.size() < 4) return rep;

    RuleResult rule;
    rule.id = "app_uninstall_residue";
    rule.category = CategoryId::InstallLeftovers;
    rule.name = sysclean::i18n::Text(L"卸载残留: ") + app.displayName;
    rule.description = sysclean::i18n::Text(L"卸载后定向追踪到的 AppData / ProgramData 配置与缓存残留");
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
                if (st.hitLimit || cancelFlag.load()) continue;
                CleanItem ci;
                ci.path = full;
                ci.sizeBytes = st.totalBytes;
                ci.actionKind = ItemActionKind::DeleteDirectoryTree;
                ci.detail = hasSiblings
                                ? sysclean::i18n::Text(L"同系列仍有其他版本并存，共享配置目录默认保留（如需彻底清空可手动勾选）")
                                : sysclean::i18n::Text(L"匹配软件名的配置/缓存残留");
                ci.lastModifiedUnix = st.newestWriteUnix;
                if (!PopulateCleanItemIdentity(ci,&cancelFlag)) continue;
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
