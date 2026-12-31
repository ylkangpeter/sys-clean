#include "ui/i18n.hpp"
#include "engine/scanners.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <knownfolders.h>

#include <algorithm>
#include <unordered_set>

namespace sysclean::scanners {

using namespace util;

namespace {

bool IsSafeDir(const std::wstring& path) {
    if (path.empty()) return false;
    DWORD attrs = GetFileAttributesW(ToLongPath(path).c_str());
    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           !IsReparsePoint(attrs) &&
           !IsCloudPlaceholder(attrs);
}

void AddCacheDirItem(
    const std::wstring& dirPath,
    const std::wstring& detail,
    const std::atomic<bool>& cancelFlag,
    std::unordered_set<std::wstring>& seen,
    std::vector<CleanItem>& outItems) {
    if (!IsSafeDir(dirPath)) return;
    std::wstring key = CanonicalKey(dirPath);
    if (!seen.insert(key).second) return;

    TreeStats st = MeasureDirectoryTree(dirPath, cancelFlag, 12, 40000);
    if (st.hitLimit || cancelFlag.load() || (st.totalBytes == 0 && st.fileCount == 0)) return;

    CleanItem item;
    item.path = dirPath;
    item.sizeBytes = st.totalBytes;
    item.lastModifiedUnix = st.newestWriteUnix;
    item.actionKind = ItemActionKind::ClearDirectoryContents;
    item.detail = detail + L" · " + FormatCount(st.fileCount) + sysclean::i18n::Text(L" 个文件");
    if (!PopulateCleanItemIdentity(item, &cancelFlag)) return;
    outItems.push_back(std::move(item));
}

void FinalizeRule(ScanContext& ctx, RuleResult&& rule, bool defaultSelected, std::vector<RuleResult>& out) {
    rule.lockedByPrivilege = (rule.requiresAdmin && !ctx.isAdmin);
    if (defaultSelected && !rule.lockedByPrivilege) {
        for (auto& item : rule.items) item.selected = true;
    }
    std::sort(rule.items.begin(), rule.items.end(), [](const CleanItem& a, const CleanItem& b) {
        return a.sizeBytes > b.sizeBytes;
    });
    ctx.runningBytes += rule.TotalBytes();
    if (!rule.items.empty()) out.push_back(std::move(rule));
}

void ScanChromiumUserData(
    const std::wstring& userDataDir,
    const std::wstring& browserLabel,
    const std::atomic<bool>& cancelFlag,
    std::unordered_set<std::wstring>& seen,
    std::vector<CleanItem>& outItems) {
    if (!IsSafeDir(userDataDir)) return;

    // Top-level pure caches
    for (const auto& sub : {L"ShaderCache", L"GrShaderCache", L"Crashpad\\reports"}) {
        AddCacheDirItem(JoinPath(userDataDir, sub), browserLabel + sysclean::i18n::Text(L" 渲染/崩溃纯缓存"), cancelFlag, seen, outItems);
    }

    // Profiles: Default and Profile *
    std::wstring search = JoinPath(userDataDir, L"*");
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileW(search.c_str(), &wfd));
    if (!fg.valid()) return;

    const wchar_t* profileCaches[] = {
        L"Cache\\Cache_Data",
        L"Code Cache",
        L"GPUCache",
        L"DawnWebGPUCache",
        L"DawnGraphiteCache",
        L"ShaderCache",
        L"Service Worker\\CacheStorage"
    };

    do {
        if (cancelFlag.load(std::memory_order_relaxed)) break;
        if (!(wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) continue;
        std::wstring name = wfd.cFileName;
        if (!EqualsI(name, L"Default") && !StartsWithI(name, L"Profile ")) continue;
        std::wstring profDir = JoinPath(userDataDir, name);
        for (const wchar_t* sub : profileCaches) {
            AddCacheDirItem(JoinPath(profDir, sub), browserLabel + L" (" + name + sysclean::i18n::Text(L") 纯缓存"), cancelFlag, seen, outItems);
        }
    } while (FindNextFileW(fg, &wfd));
}

} // namespace

void ScanAppCaches(ScanContext& ctx, std::vector<RuleResult>& out) {
    std::wstring localApp = GetKnownFolder(FOLDERID_LocalAppData);
    std::wstring roaming = GetKnownFolder(FOLDERID_RoamingAppData);

    // 1. Chromium browsers
    ctx.Report(sysclean::i18n::Text(L"正在扫描浏览器与软件缓存"), sysclean::i18n::Text(L"Edge / Chrome / Brave 纯缓存"), 0.84);
    {
        RuleResult rule;
        rule.id = "chromium_caches";
        rule.category = CategoryId::AppCaches;
        rule.name = sysclean::i18n::Text(L"Chromium 内核浏览器纯缓存");
        rule.description = sysclean::i18n::Text(L"严格仅清理网页/代码/GPU/SW 缓存，100% 保留登录态、Cookies、历史记录与书签");
        rule.risk = RiskLevel::Safe;

        std::unordered_set<std::wstring> seen;
        if (!localApp.empty()) {
            ScanChromiumUserData(JoinPath(localApp, L"Microsoft\\Edge\\User Data"), L"Edge", ctx.cancelFlag, seen, rule.items);
            ScanChromiumUserData(JoinPath(localApp, L"Google\\Chrome\\User Data"), L"Chrome", ctx.cancelFlag, seen, rule.items);
            ScanChromiumUserData(JoinPath(localApp, L"BraveSoftware\\Brave-Browser\\User Data"), L"Brave", ctx.cancelFlag, seen, rule.items);
        }
        FinalizeRule(ctx, std::move(rule), true, out);
    }

    if (ctx.cancelFlag.load()) return;

    // 2. Firefox caches
    ctx.Report(sysclean::i18n::Text(L"正在扫描浏览器与软件缓存"), sysclean::i18n::Text(L"Firefox 纯缓存"), 0.86);
    {
        RuleResult rule;
        rule.id = "firefox_caches";
        rule.category = CategoryId::AppCaches;
        rule.name = sysclean::i18n::Text(L"Firefox 浏览器纯缓存");
        rule.description = sysclean::i18n::Text(L"清理 cache2、startupCache、shader-cache 与 jumpListCache");
        rule.risk = RiskLevel::Safe;

        std::unordered_set<std::wstring> seen;
        if (!localApp.empty()) {
            std::wstring profilesDir = JoinPath(localApp, L"Mozilla\\Firefox\\Profiles");
            if (IsSafeDir(profilesDir)) {
                std::wstring search = JoinPath(profilesDir, L"*");
                WIN32_FIND_DATAW wfd = {};
                FindGuard fg(FindFirstFileW(search.c_str(), &wfd));
                if (fg.valid()) {
                    do {
                        if (!(wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                        if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) continue;
                        std::wstring name = wfd.cFileName;
                        if (name == L"." || name == L"..") continue;
                        std::wstring prof = JoinPath(profilesDir, name);
                        for (const auto& sub : {L"cache2", L"startupCache", L"shader-cache", L"jumpListCache"}) {
                            AddCacheDirItem(JoinPath(prof, sub), L"Firefox (" + name + sysclean::i18n::Text(L") 缓存"), ctx.cancelFlag, seen, rule.items);
                        }
                    } while (FindNextFileW(fg, &wfd));
                }
            }
        }
        FinalizeRule(ctx, std::move(rule), true, out);
    }

    if (ctx.cancelFlag.load()) return;

    // 3. Desktop & Electron apps
    ctx.Report(sysclean::i18n::Text(L"正在扫描浏览器与软件缓存"), sysclean::i18n::Text(L"VS Code / Teams / Electron / 通讯软件缓存"), 0.89);
    {
        RuleResult rule;
        rule.id = "desktop_electron_caches";
        rule.category = CategoryId::AppCaches;
        rule.name = sysclean::i18n::Text(L"桌面与 Electron 应用缓存");
        rule.description = sysclean::i18n::Text(L"清理 VS Code、Teams、Discord、Slack、Notion、Obsidian 等应用可重建缓存与日志（保留账号与聊天记录）");
        rule.risk = RiskLevel::Safe;

        std::unordered_set<std::wstring> seen;
        if (!roaming.empty()) {
            for (const auto& sub : {L"Code\\Cache", L"Code\\CachedData", L"Code\\CachedExtensionVSIXs",
                                    L"Code\\GPUCache", L"Code\\Crashpad\\reports", L"Code\\logs"}) {
                AddCacheDirItem(JoinPath(roaming, sub), sysclean::i18n::Text(L"VS Code 缓存/日志"), ctx.cancelFlag, seen, rule.items);
            }
        }

        // Teams WebView cache
        if (!localApp.empty()) {
            std::wstring teamsBase = JoinPath(localApp, L"Packages\\MSTeams_8wekyb3d8bbwe\\LocalCache\\Microsoft\\MSTeams\\EBWebView\\Default");
            AddCacheDirItem(JoinPath(teamsBase, L"Cache\\Cache_Data"), sysclean::i18n::Text(L"Microsoft Teams 网页缓存"), ctx.cancelFlag, seen, rule.items);
            AddCacheDirItem(JoinPath(teamsBase, L"Code Cache"), sysclean::i18n::Text(L"Microsoft Teams 代码缓存"), ctx.cancelFlag, seen, rule.items);
        }

        // Common Electron apps
        if (!roaming.empty()) {
            for (const auto& app : {L"discord", L"Slack", L"Notion", L"obsidian"}) {
                std::wstring base = JoinPath(roaming, app);
                if (!IsSafeDir(base)) continue;
                for (const auto& sub : {L"Cache", L"Code Cache", L"GPUCache", L"Crashpad\\reports"}) {
                    AddCacheDirItem(JoinPath(base, sub), std::wstring(app) + sysclean::i18n::Text(L" 应用纯缓存"), ctx.cancelFlag, seen, rule.items);
                }
            }

            // WeChat plugin temp & Tencent logs (never touches Msg/FileStorage!)
            AddCacheDirItem(JoinPath(roaming, L"Tencent\\Logs"), sysclean::i18n::Text(L"腾讯客户端运行日志"), ctx.cancelFlag, seen, rule.items);
            std::wstring wxPlugins = JoinPath(roaming, L"Tencent\\WeChat\\XPlugin\\Plugins");
            if (IsSafeDir(wxPlugins)) {
                std::wstring search = JoinPath(wxPlugins, L"*");
                WIN32_FIND_DATAW wfd = {};
                FindGuard fg(FindFirstFileW(search.c_str(), &wfd));
                if (fg.valid()) {
                    do {
                        if (!(wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                        if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) continue;
                        std::wstring name = wfd.cFileName;
                        if (name == L"." || name == L"..") continue;
                        AddCacheDirItem(JoinPath(JoinPath(wxPlugins, name), L"Temp"), sysclean::i18n::Text(L"微信插件临时文件"), ctx.cancelFlag, seen, rule.items);
                    } while (FindNextFileW(fg, &wfd));
                }
            }
        }
        FinalizeRule(ctx, std::move(rule), true, out);
    }
}

void ScanDevCaches(ScanContext& ctx, std::vector<RuleResult>& out) {
    std::wstring localApp = GetKnownFolder(FOLDERID_LocalAppData);
    std::wstring roaming = GetKnownFolder(FOLDERID_RoamingAppData);
    std::wstring profile = GetKnownFolder(FOLDERID_Profile);

    // 1. Package manager download caches
    ctx.Report(sysclean::i18n::Text(L"正在扫描开发与包管理缓存"), L"WinGet / pip / npm / NuGet / Yarn", 0.93);
    {
        RuleResult rule;
        rule.id = "pkg_manager_caches";
        rule.category = CategoryId::DevCaches;
        rule.name = sysclean::i18n::Text(L"包管理器下载缓存");
        rule.description = sysclean::i18n::Text(L"清理 WinGet、pip、npm、NuGet、Yarn 的 HTTP/包归档缓存（不影响已安装依赖）");
        rule.risk = RiskLevel::Safe;

        std::unordered_set<std::wstring> seen;
        if (!localApp.empty()) {
            AddCacheDirItem(JoinPath(localApp, L"pip\\Cache"), sysclean::i18n::Text(L"pip 下载缓存"), ctx.cancelFlag, seen, rule.items);
            AddCacheDirItem(JoinPath(localApp, L"npm-cache\\_cacache"), sysclean::i18n::Text(L"npm 包缓存"), ctx.cancelFlag, seen, rule.items);
            AddCacheDirItem(JoinPath(localApp, L"NuGet\\v3-cache"), sysclean::i18n::Text(L"NuGet v3 包缓存"), ctx.cancelFlag, seen, rule.items);
            AddCacheDirItem(JoinPath(localApp, L"Yarn\\Cache"), sysclean::i18n::Text(L"Yarn 包缓存"), ctx.cancelFlag, seen, rule.items);
            AddCacheDirItem(JoinPath(localApp, L"Temp\\WinGet"), sysclean::i18n::Text(L"WinGet 安装包下载缓存"), ctx.cancelFlag, seen, rule.items);
        }
        if (!roaming.empty()) {
            AddCacheDirItem(JoinPath(roaming, L"npm-cache\\_cacache"), sysclean::i18n::Text(L"npm (Roaming) 包缓存"), ctx.cancelFlag, seen, rule.items);
        }
        FinalizeRule(ctx, std::move(rule), true, out);
    }

    if (ctx.cancelFlag.load()) return;

    // 2. Compiler & crate archive caches
    ctx.Report(sysclean::i18n::Text(L"正在扫描开发与包管理缓存"), sysclean::i18n::Text(L"Cargo / Go / JetBrains 缓存与日志"), 0.97);
    {
        RuleResult rule;
        rule.id = "compiler_crate_caches";
        rule.category = CategoryId::DevCaches;
        rule.name = sysclean::i18n::Text(L"编译与语言生态缓存 (Cargo / Go / JetBrains)");
        rule.description = sysclean::i18n::Text(L"清理后下次构建将重新下载或编译缓存（默认不勾选，适合释放大量开发盘空间）");
        rule.risk = RiskLevel::Moderate;

        std::unordered_set<std::wstring> seen;
        if (!profile.empty()) {
            AddCacheDirItem(JoinPath(profile, L".cargo\\registry\\cache"), sysclean::i18n::Text(L"Cargo .crate 压缩包缓存"), ctx.cancelFlag, seen, rule.items);
        }
        if (!localApp.empty()) {
            AddCacheDirItem(JoinPath(localApp, L"go-build"), sysclean::i18n::Text(L"Go 编译构建缓存"), ctx.cancelFlag, seen, rule.items);

            std::wstring jb = JoinPath(localApp, L"JetBrains");
            if (IsSafeDir(jb)) {
                std::wstring search = JoinPath(jb, L"*");
                WIN32_FIND_DATAW wfd = {};
                FindGuard fg(FindFirstFileW(search.c_str(), &wfd));
                if (fg.valid()) {
                    do {
                        if (!(wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                        if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) continue;
                        std::wstring name = wfd.cFileName;
                        if (name == L"." || name == L"..") continue;
                        AddCacheDirItem(JoinPath(JoinPath(jb, name), L"log"), sysclean::i18n::Text(L"JetBrains IDE 日志 (") + name + L")", ctx.cancelFlag, seen, rule.items);
                    } while (FindNextFileW(fg, &wfd));
                }
            }
        }
        FinalizeRule(ctx, std::move(rule), false, out);
    }
}

} // namespace sysclean::scanners
