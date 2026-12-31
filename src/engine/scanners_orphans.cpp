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

bool IsGuidDirName(std::wstring_view name) {
    if (name.size() != 38 || name.front() != L'{' || name.back() != L'}') return false;
    for (size_t i = 1; i < 37; ++i) {
        wchar_t c = name[i];
        if (i == 9 || i == 14 || i == 19 || i == 24) {
            if (c != L'-') return false;
        } else if (!iswxdigit(c)) {
            return false;
        }
    }
    return true;
}

void FinalizeRule(ScanContext& ctx, RuleResult&& rule, bool defaultSelected, std::vector<RuleResult>& out) {
    rule.lockedByPrivilege = (rule.requiresAdmin && !ctx.isAdmin);
    if (defaultSelected && !rule.lockedByPrivilege) {
        for (auto& item : rule.items) {
            item.selected = true;
        }
    }
    std::sort(rule.items.begin(), rule.items.end(), [](const CleanItem& a, const CleanItem& b) {
        return a.sizeBytes > b.sizeBytes;
    });
    ctx.runningBytes += rule.TotalBytes();
    if (!rule.items.empty()) {
        out.push_back(std::move(rule));
    }
}

} // namespace

void DetectDeadProgramDir(
    const std::wstring& dirPath,
    int64_t minAgeSeconds,
    const InstalledSoftwareIndex& installed,
    const std::atomic<bool>& cancelFlag,
    std::vector<CleanItem>& outItems) {
    std::wstring name = GetFileName(dirPath);
    if (IsProtectedDirectoryName(name)) return;
    if (installed.IsActiveServiceFolder(name)) return;
    if (installed.MatchesInstalledAppOrVendor(name)) return;

    DWORD attrs = GetFileAttributesW(ToLongPath(dirPath).c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || IsReparsePoint(attrs) || IsCloudPlaceholder(attrs) ||
        !(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        return;
    }

    TreeStats st = MeasureDirectoryTree(dirPath, cancelFlag, 6, 2000);
    if (st.hitLimit || st.hasExecutable) return;

    // If directory has files, ensure newest modification is older than threshold
    uint64_t now = NowUnixSeconds();
    if (st.fileCount > 0) {
        if (!util::IsOlderThanMinAge(st.newestWriteUnix, now, minAgeSeconds)) {
            return;
        }
    } else {
        // Truly empty directory: verify folder itself isn't freshly created
        WIN32_FILE_ATTRIBUTE_DATA fad = {};
        if (GetFileAttributesExW(ToLongPath(dirPath).c_str(), GetFileExInfoStandard, &fad)) {
            if (AgeSeconds(fad.ftLastWriteTime) < minAgeSeconds) return;
        }
    }

    CleanItem item;
    item.path = dirPath;
    item.sizeBytes = st.totalBytes;
    item.lastModifiedUnix = st.newestWriteUnix;
    item.actionKind = ItemActionKind::DeleteDirectoryTree;
    if (st.fileCount == 0) {
        item.detail = sysclean::i18n::Text(L"空目录，属于软件卸载后遗留的空壳文件夹");
    } else {
        item.detail = sysclean::i18n::Text(L"含 ") + FormatCount(st.fileCount) + sysclean::i18n::Text(L" 个残留文件，无任何可执行程序组件 (.exe/.dll/.sys)");
    }
    if (!PopulateCleanItemIdentity(item, &cancelFlag)) return;
    outItems.push_back(std::move(item));
}

void ScanInstallLeftovers(ScanContext& ctx, std::vector<RuleResult>& out) {
    std::wstring pf64 = GetKnownFolder(FOLDERID_ProgramFilesX64);
    std::wstring pf86 = GetKnownFolder(FOLDERID_ProgramFilesX86);
    std::wstring localApp = GetKnownFolder(FOLDERID_LocalAppData);
    std::wstring localLow = GetKnownFolder(FOLDERID_LocalAppDataLow);
    std::wstring roaming = GetKnownFolder(FOLDERID_RoamingAppData);
    std::wstring progData = GetKnownFolder(FOLDERID_ProgramData);
    std::wstring sysRoot = GetSystemDriveRoot();

    // 1. Dead Program Files shells
    ctx.Report(sysclean::i18n::Text(L"正在扫描安装残留与孤立配置"), sysclean::i18n::Text(L"Program Files 空壳卸载残留目录"), 0.44);
    {
        RuleResult rule;
        rule.id = "dead_program_dirs";
        rule.category = CategoryId::InstallLeftovers;
        rule.name = sysclean::i18n::Text(L"Program Files 卸载空壳残留目录");
        rule.description = sysclean::i18n::Text(L"扫描无任何 .exe/.dll/.sys/.msi 组件且超过 7 天未活动的程序安装目录");
        rule.risk = RiskLevel::Moderate;
        rule.requiresAdmin = true;

        std::unordered_set<std::wstring> seenRoots;
        std::vector<std::wstring> roots;
        if (!pf64.empty()) roots.push_back(pf64);
        if (!pf86.empty()) roots.push_back(pf86);
        if (!localApp.empty()) roots.push_back(JoinPath(localApp, L"Programs"));
        for (const auto& root : roots) {
            if (root.empty() || !IsDirectoryRaw(root)) continue;
            if (!seenRoots.insert(CanonicalKey(root)).second) continue;

            std::wstring search = JoinPath(root, L"*");
            WIN32_FIND_DATAW wfd = {};
            FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH));
            if (!fg.valid()) continue;

            do {
                if (ctx.cancelFlag.load(std::memory_order_relaxed)) break;
                const wchar_t* name = wfd.cFileName;
                if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) continue;
                if (!(wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) continue;
                if (wfd.dwFileAttributes & FILE_ATTRIBUTE_SYSTEM) continue;
                DetectDeadProgramDir(JoinPath(root, name), 7LL * 86400, ctx.installed, ctx.cancelFlag, rule.items);
            } while (FindNextFileW(fg, &wfd));
        }
        FinalizeRule(ctx, std::move(rule), false, out);
    }

    if (ctx.cancelFlag.load()) return;

    // 2. Orphaned AppData / ProgramData configs
    ctx.Report(sysclean::i18n::Text(L"正在扫描安装残留与孤立配置"), sysclean::i18n::Text(L"AppData / ProgramData 孤立配置"), 0.50);
    {
        RuleResult rule;
        rule.id = "orphan_appdata_configs";
        rule.category = CategoryId::InstallLeftovers;
        rule.name = sysclean::i18n::Text(L"AppData / ProgramData 孤立软件配置");
        rule.description = sysclean::i18n::Text(L"超过 30 天未活动、不含可执行文件且未匹配本机任何已安装软件的遗留目录（默认不勾选，请按需审阅）");
        rule.risk = RiskLevel::Moderate;

        struct RootSpec {
            std::wstring path;
            const wchar_t* label;
        };
        std::vector<RootSpec> roots = {
            {roaming, L"AppData\\Roaming"},
            {localApp, L"AppData\\Local"},
            {localLow, L"AppData\\LocalLow"},
            {progData, L"ProgramData"}
        };
        std::unordered_set<std::wstring> seen;
        const uint64_t now = NowUnixSeconds();
        constexpr int64_t kMinInactiveSec = 30LL * 86400;

        for (const auto& rs : roots) {
            if (rs.path.empty() || !IsDirectoryRaw(rs.path)) continue;
            if (!seen.insert(CanonicalKey(rs.path)).second) continue;

            std::wstring search = JoinPath(rs.path, L"*");
            WIN32_FIND_DATAW wfd = {};
            FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH));
            if (!fg.valid()) continue;

            do {
                if (ctx.cancelFlag.load(std::memory_order_relaxed)) break;
                const wchar_t* name = wfd.cFileName;
                if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) continue;
                if (!(wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes) || (wfd.dwFileAttributes & FILE_ATTRIBUTE_SYSTEM)) continue;

                std::wstring folderName(name);
                if (IsProtectedDirectoryName(folderName)) continue;
                if (ctx.installed.MatchesInstalledAppOrVendor(folderName)) continue;

                std::wstring full = JoinPath(rs.path, folderName);
                TreeStats st = MeasureDirectoryTree(full, ctx.cancelFlag, 7, 3000);
                // Protect portable apps containing .exe/.sys/.msi
                if (st.hasStrongExecutable || st.hitLimit) continue;

                uint64_t newest = st.newestWriteUnix > 0 ? st.newestWriteUnix : FileTimeToUnixSeconds(wfd.ftLastWriteTime);
                if (!util::IsOlderThanMinAge(newest, now, kMinInactiveSec)) {
                    continue;
                }
                int64_t days = (newest > 0 && now > newest) ? static_cast<int64_t>((now - newest) / 86400) : 30;

                CleanItem item;
                item.path = full;
                item.sizeBytes = st.totalBytes;
                item.lastModifiedUnix = newest;
                item.actionKind = ItemActionKind::DeleteDirectoryTree;
                item.detail = std::wstring(rs.label) + sysclean::i18n::Text(L" · 超过 ") + std::to_wstring(days) +
                              sysclean::i18n::Text(L" 天未活动，未匹配任何已安装软件");
                if (!PopulateCleanItemIdentity(item, &ctx.cancelFlag)) continue;
                rule.items.push_back(std::move(item));
            } while (FindNextFileW(fg, &wfd));
        }
        FinalizeRule(ctx, std::move(rule), false, out);
    }

    if (ctx.cancelFlag.load()) return;

    // 3. InstallShield & installer temp extraction caches
    ctx.Report(sysclean::i18n::Text(L"正在扫描安装残留与孤立配置"), sysclean::i18n::Text(L"InstallShield 与安装包解压残留"), 0.54);
    {
        RuleResult rule;
        rule.id = "orphan_installshield_cache";
        rule.category = CategoryId::InstallLeftovers;
        rule.name = sysclean::i18n::Text(L"InstallShield 与安装包解压残留");
        rule.description = sysclean::i18n::Text(L"清理已卸载程序的 InstallShield GUID 目录、SquirrelTemp 及过期解压包");
        rule.risk = RiskLevel::Moderate;
        rule.requiresAdmin = true;

        const uint64_t now = NowUnixSeconds();
        constexpr int64_t kMinInstallAgeSec = 14LL * 86400;

        // InstallShield {GUID} folders
        if (!pf86.empty()) {
            std::wstring isDir = JoinPath(pf86, L"InstallShield Installation Information");
            DWORD isAttrs = GetFileAttributesW(ToLongPath(isDir).c_str());
            if (isAttrs != INVALID_FILE_ATTRIBUTES && (isAttrs & FILE_ATTRIBUTE_DIRECTORY) &&
                !IsReparsePoint(isAttrs) && !IsCloudPlaceholder(isAttrs)) {
                std::wstring search = JoinPath(isDir, L"*");
                WIN32_FIND_DATAW wfd = {};
                FindGuard fg(FindFirstFileW(search.c_str(), &wfd));
                if (fg.valid()) {
                    do {
                        if (!(wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                        if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) continue;
                        std::wstring name = wfd.cFileName;
                        if (!IsGuidDirName(name)) continue;
                        if (ctx.installed.IsRegisteredProductGuid(name)) continue;

                        std::wstring full = JoinPath(isDir, name);
                        TreeStats st = MeasureDirectoryTree(full, ctx.cancelFlag, 5, 2000);
                        if (st.hitLimit) continue;
                        uint64_t newest = st.newestWriteUnix > 0 ? st.newestWriteUnix : FileTimeToUnixSeconds(wfd.ftLastWriteTime);
                        if (!util::IsOlderThanMinAge(newest, now, kMinInstallAgeSec)) continue;

                        CleanItem item;
                        item.path = full;
                        item.sizeBytes = st.totalBytes;
                        item.lastModifiedUnix = newest;
                        item.actionKind = ItemActionKind::DeleteDirectoryTree;
                        item.detail = sysclean::i18n::Text(L"未在卸载列表中注册的孤立 InstallShield 安装缓存");
                        if (!PopulateCleanItemIdentity(item, &ctx.cancelFlag)) continue;
                        rule.items.push_back(std::move(item));
                    } while (FindNextFileW(fg, &wfd));
                }
            }
        }

        // SquirrelTemp / Downloaded Installations / Config.Msi
        std::vector<std::wstring> installTemps;
        if (!localApp.empty()) {
            installTemps.push_back(JoinPath(localApp, L"SquirrelTemp"));
            installTemps.push_back(JoinPath(localApp, L"Downloaded Installations"));
        }
        for (const auto& candidate : installTemps) {
            DWORD candAttrs = GetFileAttributesW(ToLongPath(candidate).c_str());
            if (candAttrs == INVALID_FILE_ATTRIBUTES || !(candAttrs & FILE_ATTRIBUTE_DIRECTORY) ||
                IsReparsePoint(candAttrs) || IsCloudPlaceholder(candAttrs)) {
                continue;
            }
            std::wstring search = JoinPath(candidate, L"*");
            WIN32_FIND_DATAW wfd = {};
            FindGuard fg(FindFirstFileW(search.c_str(), &wfd));
            if (!fg.valid()) continue;
            do {
                const wchar_t* name = wfd.cFileName;
                if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) continue;
                if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) continue;
                std::wstring full = JoinPath(candidate, name);
                if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    TreeStats st = MeasureDirectoryTree(full, ctx.cancelFlag, 5, 3000);
                    if (st.hitLimit) continue;
                    uint64_t newest = st.newestWriteUnix > 0 ? st.newestWriteUnix : FileTimeToUnixSeconds(wfd.ftLastWriteTime);
                    if (!util::IsOlderThanMinAge(newest, now, kMinInstallAgeSec)) continue;
                    CleanItem item;
                    item.path = full;
                    item.sizeBytes = st.totalBytes;
                    item.lastModifiedUnix = newest;
                    item.actionKind = ItemActionKind::DeleteDirectoryTree;
                    item.detail = sysclean::i18n::Text(L"超过 14 天的软件更新/安装解压残留");
                    if (!PopulateCleanItemIdentity(item, &ctx.cancelFlag)) continue;
                    rule.items.push_back(std::move(item));
                } else {
                    if (AgeSeconds(wfd.ftLastWriteTime) < kMinInstallAgeSec) continue;
                    CleanItem item;
                    item.path = full;
                    item.sizeBytes = CombineFileSize(wfd.nFileSizeHigh, wfd.nFileSizeLow);
                    item.lastModifiedUnix = FileTimeToUnixSeconds(wfd.ftLastWriteTime);
                    item.actionKind = ItemActionKind::RemoveFile;
                    item.detail = sysclean::i18n::Text(L"超过 14 天的安装包临时文件");
                    if (!PopulateCleanItemIdentity(item, &ctx.cancelFlag)) continue;
                    rule.items.push_back(std::move(item));
                }
            } while (FindNextFileW(fg, &wfd));
        }

        if (!sysRoot.empty()) {
            std::wstring cfgMsi = JoinPath(sysRoot, L"Config.Msi");
            DWORD cfgAttrs = GetFileAttributesW(ToLongPath(cfgMsi).c_str());
            if (cfgAttrs != INVALID_FILE_ATTRIBUTES && (cfgAttrs & FILE_ATTRIBUTE_DIRECTORY) &&
                !IsReparsePoint(cfgAttrs) && !IsCloudPlaceholder(cfgAttrs)) {
                TreeStats st = MeasureDirectoryTree(cfgMsi, ctx.cancelFlag, 3, 2000);
                if (!st.hitLimit && st.totalBytes > 0 && util::IsOlderThanMinAge(st.newestWriteUnix, now, 7LL * 86400)) {
                    CleanItem item;
                    item.path = cfgMsi;
                    item.sizeBytes = st.totalBytes;
                    item.lastModifiedUnix = st.newestWriteUnix;
                    item.actionKind = ItemActionKind::ClearDirectoryContents;
                    item.detail = sysclean::i18n::Text(L"Windows Installer 回滚临时目录（超过 7 天）");
                    if (PopulateCleanItemIdentity(item, &ctx.cancelFlag)) {
                        rule.items.push_back(std::move(item));
                    }
                }
            }
        }
        FinalizeRule(ctx, std::move(rule), true, out);
    }
}

} // namespace sysclean::scanners
