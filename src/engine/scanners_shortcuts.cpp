#include "ui/i18n.hpp"
#include "engine/scanners.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <knownfolders.h>
#include <objbase.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <shobjidl.h>

#include <cwchar>
#include <unordered_set>

namespace sysclean::scanners {

using namespace util;

namespace {

bool TryResolveTargetFromIDList(IShellLinkW* psl, std::wstring& outPath) {
    outPath.clear();
    PIDLIST_ABSOLUTE pidl = nullptr;
    if (FAILED(psl->GetIDList(&pidl)) || !pidl) {
        return false;
    }
    bool resolved = false;
    IShellItem* psi = nullptr;
    if (SUCCEEDED(SHCreateItemFromIDList(pidl, IID_IShellItem, reinterpret_cast<void**>(&psi))) && psi) {
        PWSTR displayName = nullptr;
        if (SUCCEEDED(psi->GetDisplayName(SIGDN_FILESYSPATH, &displayName)) && displayName) {
            if (displayName[0] != L'\0') {
                outPath = displayName;
                resolved = true;
            }
            CoTaskMemFree(displayName);
        }
        psi->Release();
    }
    CoTaskMemFree(pidl);
    return resolved;
}

bool IsLnkBroken(const std::wstring& lnkPath, std::wstring& outTarget) {
    outTarget.clear();
    IShellLinkW* psl = nullptr;
    if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, reinterpret_cast<void**>(&psl))) || !psl) {
        return false;
    }

    bool broken = false;
    IPersistFile* ppf = nullptr;
    if (SUCCEEDED(psl->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&ppf))) && ppf) {
        if (SUCCEEDED(ppf->Load(lnkPath.c_str(), STGM_READ))) {
            // Guard 1: Skip MSI advertised shortcuts (e.g. Microsoft Office)
            bool isDarwin = false;
            IShellLinkDataList* pdl = nullptr;
            if (SUCCEEDED(psl->QueryInterface(IID_IShellLinkDataList, reinterpret_cast<void**>(&pdl))) && pdl) {
                void* pData = nullptr;
                if (SUCCEEDED(pdl->CopyDataBlock(EXP_DARWIN_ID_SIG, &pData)) && pData) {
                    isDarwin = true;
                    LocalFree(pData);
                }
                pdl->Release();
            }

            if (!isDarwin) {
                wchar_t rawTarget[MAX_PATH] = {};
                HRESULT hrPath = psl->GetPath(rawTarget, MAX_PATH, nullptr, SLGP_RAWPATH);
                std::wstring candidate;
                bool hasCandidate = false;
                if (hrPath == S_OK && rawTarget[0] != L'\0') {
                    size_t rawLen = std::wcslen(rawTarget);
                    if (rawLen >= MAX_PATH - 1) {
                        // Avoid false positives from MAX_PATH truncation
                        hasCandidate = TryResolveTargetFromIDList(psl, candidate);
                    } else {
                        candidate = rawTarget;
                        hasCandidate = true;
                    }
                } else if (FAILED(hrPath)) {
                    hasCandidate = TryResolveTargetFromIDList(psl, candidate);
                }

                // Guard 2: Skip virtual Shell / UWP / Control Panel PIDL shortcuts
                if (hasCandidate && !candidate.empty()) {
                    std::wstring expanded = ExpandEnv(candidate);
                    // Guard 3: Skip network shares and removable/optical drives
                    if (IsFixedLocalPath(expanded) && !PathExistsWithWow64Check(expanded)) {
                        outTarget = expanded;
                        broken = true;
                    }
                }
            }
        }
        ppf->Release();
    }
    psl->Release();
    return broken;
}

bool IsLocalUrlBroken(const std::wstring& urlPath, std::wstring& outTarget) {
    outTarget.clear();
    wchar_t buf[1024] = {};
    DWORD len = GetPrivateProfileStringW(L"InternetShortcut", L"URL", L"", buf, 1024, urlPath.c_str());
    if (len == 0) return false;
    std::wstring url(buf, len);
    if (!StartsWithI(url, L"file:///")) return false;

    wchar_t decoded[2048] = {};
    DWORD decodedLen = 2048;
    if (FAILED(PathCreateFromUrlW(url.c_str(), decoded, &decodedLen, 0)) || decodedLen == 0) {
        return false;
    }
    std::wstring path(decoded, decodedLen);
    for (wchar_t& c : path) {
        if (c == L'/') c = L'\\';
    }
    if (IsFixedLocalPath(path) && !PathExistsWithWow64Check(path)) {
        outTarget = path;
        return true;
    }
    return false;
}

void ScanDirImpl(
    const std::wstring& dirPath,
    bool recursive,
    bool isRecentDir,
    int depth,
    int maxDepth,
    const std::atomic<bool>& cancelFlag,
    std::unordered_set<std::wstring>& seen,
    std::vector<CleanItem>& outItems) {
    if (dirPath.empty() || !IsDirectoryRaw(dirPath) || depth > maxDepth || cancelFlag.load(std::memory_order_relaxed)) {
        return;
    }
    std::wstring search = JoinPath(ToLongPath(dirPath), L"*");
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH));
    if (!fg.valid()) return;

    do {
        if (cancelFlag.load(std::memory_order_relaxed)) return;
        const wchar_t* name = wfd.cFileName;
        if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) continue;
        if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) continue;

        std::wstring full = JoinPath(dirPath, name);
        if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (recursive) {
                ScanDirImpl(full, true, isRecentDir, depth + 1, maxDepth, cancelFlag, seen, outItems);
            }
            continue;
        }

        std::wstring ext = GetExtensionLower(name);
        if (ext != L".lnk" && ext != L".url") continue;
        if (!seen.insert(CanonicalKey(full)).second) continue;

        std::wstring brokenTarget;
        bool broken = (ext == L".lnk") ? IsLnkBroken(full, brokenTarget) : IsLocalUrlBroken(full, brokenTarget);
        if (broken) {
            CleanItem item;
            item.path = full;
            item.valueName = brokenTarget;
            item.sizeBytes = CombineFileSize(wfd.nFileSizeHigh, wfd.nFileSizeLow);
            item.lastModifiedUnix = FileTimeToUnixSeconds(wfd.ftLastWriteTime);
            item.actionKind = ItemActionKind::RemoveFile;
            item.detail = (isRecentDir ? sysclean::i18n::Text(L"最近文档 · ") : L"") + std::wstring(sysclean::i18n::Text(L"指向已不存在的目标: ")) + brokenTarget;
            if (!PopulateCleanItemIdentity(item)) continue;
            outItems.push_back(std::move(item));
        }
    } while (FindNextFileW(fg, &wfd));
}

} // namespace

void ScanBrokenShortcutsInDir(
    const std::wstring& rootDir,
    bool recursive,
    bool isRecentDir,
    const std::atomic<bool>& cancelFlag,
    std::vector<CleanItem>& outItems,
    int maxDepth) {
    ComGuard com(COINIT_APARTMENTTHREADED);
    std::unordered_set<std::wstring> seen;
    ScanDirImpl(rootDir, recursive, isRecentDir, 0, maxDepth, cancelFlag, seen, outItems);
}

void ScanBrokenShortcuts(ScanContext& ctx, std::vector<RuleResult>& out) {
    ctx.Report(sysclean::i18n::Text(L"正在扫描无效快捷方式"), sysclean::i18n::Text(L"桌面、开始菜单与快速启动"), 0.76);
    ComGuard com(COINIT_APARTMENTTHREADED);
    std::unordered_set<std::wstring> seen;

    // 1. Desktop & Start Menu & SendTo & Quick Launch
    {
        RuleResult rule;
        rule.id = "broken_desktop_start_shortcuts";
        rule.category = CategoryId::BrokenShortcuts;
        rule.name = sysclean::i18n::Text(L"桌面、开始菜单与快速启动无效快捷方式");
        rule.description = sysclean::i18n::Text(L"自动排除 UWP、MSI 广告快捷方式（如 Office）、网络共享与可移动磁盘目标");
        rule.risk = RiskLevel::Moderate;

        struct ScRoot {
            std::wstring path;
            bool recursive;
            bool needsAdmin;
        };
        std::wstring roaming = GetKnownFolder(FOLDERID_RoamingAppData);
        std::vector<ScRoot> roots = {
            {GetKnownFolder(FOLDERID_Desktop), false, false},
            {GetKnownFolder(FOLDERID_Programs), true, false},
            {GetKnownFolder(FOLDERID_StartMenu), true, false},
            {GetKnownFolder(FOLDERID_SendTo), false, false},
            {roaming.empty() ? std::wstring() : JoinPath(roaming, L"Microsoft\\Internet Explorer\\Quick Launch"), true, false},
            {GetKnownFolder(FOLDERID_PublicDesktop), false, true},
            {GetKnownFolder(FOLDERID_CommonPrograms), true, true}
        };
        for (const auto& r : roots) {
            if (r.needsAdmin && !ctx.isAdmin) continue;
            ScanDirImpl(r.path, r.recursive, false, 0, 4, ctx.cancelFlag, seen, rule.items);
        }
        ctx.runningBytes += rule.TotalBytes();
        for (auto& item : rule.items) item.selected = true;
        if (!rule.items.empty()) out.push_back(std::move(rule));
    }

    if (ctx.cancelFlag.load()) return;

    // 2. Recent documents broken .lnk
    ctx.Report(sysclean::i18n::Text(L"正在扫描无效快捷方式"), sysclean::i18n::Text(L"最近打开文档记录 (Recent)"), 0.80);
    {
        RuleResult rule;
        rule.id = "broken_recent_shortcuts";
        rule.category = CategoryId::BrokenShortcuts;
        rule.name = sysclean::i18n::Text(L"最近打开的无效快捷方式 (Recent)");
        rule.description = sysclean::i18n::Text(L"清理“快速访问/最近文件”中目标文件已被删除或移动的失效 .lnk");
        rule.risk = RiskLevel::Safe;

        ScanDirImpl(GetKnownFolder(FOLDERID_Recent), false, true, 0, 1, ctx.cancelFlag, seen, rule.items);
        ctx.runningBytes += rule.TotalBytes();
        for (auto& item : rule.items) item.selected = true;
        if (!rule.items.empty()) out.push_back(std::move(rule));
    }
}

} // namespace sysclean::scanners
