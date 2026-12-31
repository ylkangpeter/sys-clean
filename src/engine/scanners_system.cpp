#include "ui/i18n.hpp"
#include "engine/scanners.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <msi.h>
#include <shellapi.h>

#include <algorithm>
#include <unordered_set>
#include <vector>

namespace sysclean::scanners {

using namespace util;

namespace {

void CollectFilesImpl(
    const std::wstring& dirPath,
    int64_t minAgeSeconds,
    const std::atomic<bool>& cancelFlag,
    int depth,
    int maxDepth,
    size_t maxItems,
    bool checkUnlocked,
    const wchar_t* detailTag,
    std::vector<CleanItem>& outItems) {
    if (depth > maxDepth || cancelFlag.load(std::memory_order_relaxed) || outItems.size() >= maxItems) {
        return;
    }
    std::wstring search = JoinPath(ToLongPath(dirPath), L"*");
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH));
    if (!fg.valid()) return;

    do {
        if (cancelFlag.load(std::memory_order_relaxed) || outItems.size() >= maxItems) return;
        const wchar_t* name = wfd.cFileName;
        if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) {
            continue;
        }
        if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) {
            continue;
        }
        std::wstring full = JoinPath(dirPath, name);
        if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            CollectFilesImpl(full, minAgeSeconds, cancelFlag, depth + 1, maxDepth, maxItems, checkUnlocked, detailTag, outItems);
        } else {
            int64_t age = AgeSeconds(wfd.ftLastWriteTime);
            if (age < minAgeSeconds) continue;
            uint64_t size = CombineFileSize(wfd.nFileSizeHigh, wfd.nFileSizeLow);
            if (checkUnlocked && !IsFileUnlockedForDelete(full)) continue;

            CleanItem item;
            item.path = full;
            item.sizeBytes = size;
            item.lastModifiedUnix = FileTimeToUnixSeconds(wfd.ftLastWriteTime);
            item.actionKind = ItemActionKind::RemoveFile;
            item.detail = detailTag ? detailTag : sysclean::i18n::Text(L"临时文件");
            if (!PopulateCleanItemIdentity(item, &cancelFlag)) continue;
            outItems.push_back(std::move(item));
        }
    } while (FindNextFileW(fg, &wfd));
}

void CollectDirectoryChildren(
    const std::wstring& rootDir,
    int64_t minAgeSeconds,
    const std::atomic<bool>& cancelFlag,
    const wchar_t* detailTag,
    std::vector<CleanItem>& outItems) {
    if (rootDir.empty() || !IsDirectoryRaw(rootDir)) return;
    std::wstring search = JoinPath(ToLongPath(rootDir), L"*");
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH));
    if (!fg.valid()) return;

    do {
        if (cancelFlag.load(std::memory_order_relaxed)) return;
        const wchar_t* name = wfd.cFileName;
        if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) {
            continue;
        }
        if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) {
            continue;
        }
        std::wstring full = JoinPath(rootDir, name);
        if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            TreeStats st = MeasureDirectoryTree(full, cancelFlag, 10, 12000);
            if (st.hitLimit || cancelFlag.load()) continue;
            uint64_t newest = st.newestWriteUnix > 0 ? st.newestWriteUnix : FileTimeToUnixSeconds(wfd.ftLastWriteTime);
            uint64_t now = NowUnixSeconds();
            if (minAgeSeconds > 0 && !util::IsOlderThanMinAge(newest, now, minAgeSeconds)) {
                continue;
            }
            if (st.totalBytes == 0 && st.fileCount == 0 && st.dirCount > 0) continue;
            CleanItem item;
            item.path = full;
            item.sizeBytes = st.totalBytes;
            item.lastModifiedUnix = newest;
            item.actionKind = ItemActionKind::DeleteDirectoryTree;
            item.detail = detailTag ? detailTag : sysclean::i18n::Text(L"缓存目录");
            if (!PopulateCleanItemIdentity(item, &cancelFlag)) continue;
            outItems.push_back(std::move(item));
        } else {
            if (minAgeSeconds > 0 && AgeSeconds(wfd.ftLastWriteTime) < minAgeSeconds) continue;
            CleanItem item;
            item.path = full;
            item.sizeBytes = CombineFileSize(wfd.nFileSizeHigh, wfd.nFileSizeLow);
            item.lastModifiedUnix = FileTimeToUnixSeconds(wfd.ftLastWriteTime);
            item.actionKind = ItemActionKind::RemoveFile;
            item.detail = detailTag ? detailTag : sysclean::i18n::Text(L"缓存文件");
            if (!PopulateCleanItemIdentity(item, &cancelFlag)) continue;
            outItems.push_back(std::move(item));
        }
    } while (FindNextFileW(fg, &wfd));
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

void RecordMsiFile(const std::wstring& rawPath, std::unordered_set<std::wstring>& activeSet) {
    std::wstring trimmed = Trim(StripQuotes(rawPath));
    if (trimmed.empty()) return;
    activeSet.insert(CanonicalKey(trimmed));
    std::wstring leaf = ToLower(GetFileName(trimmed));
    if (!leaf.empty()) activeSet.insert(leaf);
}

void EnumRegistryMsiLocalPackages(
    const std::wstring& baseKey,
    const std::atomic<bool>& cancelFlag,
    std::unordered_set<std::wstring>& activeSet) {
    HKeyGuard hBase;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, baseKey.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hBase) != ERROR_SUCCESS) {
        return;
    }
    wchar_t sidBuf[256] = {};
    for (DWORD i = 0; i < 65536; ++i) {
        if (cancelFlag.load(std::memory_order_relaxed)) return;
        DWORD sidLen = 256;
        if (RegEnumKeyExW(hBase, i, sidBuf, &sidLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        std::wstring sidKey = baseKey + L"\\" + std::wstring(sidBuf, sidLen);

        // Products
        std::wstring prodBase = sidKey + L"\\Products";
        HKeyGuard hProd;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, prodBase.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hProd) == ERROR_SUCCESS) {
            wchar_t pBuf[128] = {};
            for (DWORD j = 0; j < 65536; ++j) {
                if (cancelFlag.load(std::memory_order_relaxed)) return;
                DWORD pLen = 128;
                if (RegEnumKeyExW(hProd, j, pBuf, &pLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                std::wstring lp;
                if (ReadRegString(HKEY_LOCAL_MACHINE, prodBase + L"\\" + pBuf + L"\\InstallProperties", L"LocalPackage", KEY_WOW64_64KEY, lp)) {
                    RecordMsiFile(lp, activeSet);
                }
            }
        }
        // Patches
        std::wstring patchBase = sidKey + L"\\Patches";
        HKeyGuard hPatch;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, patchBase.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hPatch) == ERROR_SUCCESS) {
            wchar_t pBuf[128] = {};
            for (DWORD j = 0; j < 65536; ++j) {
                if (cancelFlag.load(std::memory_order_relaxed)) return;
                DWORD pLen = 128;
                if (RegEnumKeyExW(hPatch, j, pBuf, &pLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                std::wstring lp;
                if (ReadRegString(HKEY_LOCAL_MACHINE, patchBase + L"\\" + pBuf, L"LocalPackage", KEY_WOW64_64KEY, lp)) {
                    RecordMsiFile(lp, activeSet);
                }
            }
        }
    }
}

void CollectActiveMsiPackages(
    bool isAdmin,
    const std::atomic<bool>& cancelFlag,
    std::unordered_set<std::wstring>& activeSet) {
    // Only request cross-user ("s-1-1-0") MSI enumeration when elevated;
    // without admin rights MSI returns ERROR_ACCESS_DENIED (5) on every index.
    LPCWSTR targetSid = isAdmin ? L"s-1-1-0" : nullptr;
    DWORD ctxMask = isAdmin
                        ? MSIINSTALLCONTEXT_ALL
                        : (MSIINSTALLCONTEXT_USERMANAGED | MSIINSTALLCONTEXT_USERUNMANAGED | MSIINSTALLCONTEXT_MACHINE);

    // 1. Native msi.dll products
    wchar_t prodCode[39] = {};
    std::vector<wchar_t> sidBuf(128, L'\0');
    MSIINSTALLCONTEXT ctx = MSIINSTALLCONTEXT_NONE;
    for (DWORD i = 0; i < 65536; ++i) {
        if (cancelFlag.load(std::memory_order_relaxed)) return;
        DWORD sidLen = static_cast<DWORD>(sidBuf.size());
        UINT rc = MsiEnumProductsExW(nullptr, targetSid, ctxMask, i, prodCode, &ctx, sidBuf.data(), &sidLen);
        if (rc == ERROR_MORE_DATA) {
            sidBuf.assign(static_cast<size_t>(sidLen) + 1, L'\0');
            sidLen = static_cast<DWORD>(sidBuf.size());
            rc = MsiEnumProductsExW(nullptr, targetSid, ctxMask, i, prodCode, &ctx, sidBuf.data(), &sidLen);
        }
        if (rc != ERROR_SUCCESS) break;
        wchar_t lp[MAX_PATH] = {};
        DWORD lpLen = MAX_PATH;
        if (MsiGetProductInfoExW(prodCode, sidLen > 0 ? sidBuf.data() : nullptr, ctx, INSTALLPROPERTY_LOCALPACKAGE, lp, &lpLen) == ERROR_SUCCESS) {
            RecordMsiFile(lp, activeSet);
        }
    }
    // Fallback MsiEnumProductsW
    for (DWORD i = 0; i < 65536; ++i) {
        if (cancelFlag.load(std::memory_order_relaxed)) return;
        if (MsiEnumProductsW(i, prodCode) != ERROR_SUCCESS) break;
        wchar_t lp[MAX_PATH] = {};
        DWORD lpLen = MAX_PATH;
        if (MsiGetProductInfoW(prodCode, INSTALLPROPERTY_LOCALPACKAGE, lp, &lpLen) == ERROR_SUCCESS) {
            RecordMsiFile(lp, activeSet);
        }
    }

    // 2. Native msi.dll patches
    wchar_t patchCode[39] = {};
    wchar_t targetProd[39] = {};
    for (DWORD i = 0; i < 65536; ++i) {
        if (cancelFlag.load(std::memory_order_relaxed)) return;
        DWORD sidLen = static_cast<DWORD>(sidBuf.size());
        UINT rc = MsiEnumPatchesExW(nullptr, targetSid, ctxMask, MSIPATCHSTATE_ALL, i,
                                    patchCode, targetProd, &ctx, sidBuf.data(), &sidLen);
        if (rc == ERROR_MORE_DATA) {
            sidBuf.assign(static_cast<size_t>(sidLen) + 1, L'\0');
            sidLen = static_cast<DWORD>(sidBuf.size());
            rc = MsiEnumPatchesExW(nullptr, targetSid, ctxMask, MSIPATCHSTATE_ALL, i,
                                   patchCode, targetProd, &ctx, sidBuf.data(), &sidLen);
        }
        if (rc != ERROR_SUCCESS) break;
        wchar_t lp[MAX_PATH] = {};
        DWORD lpLen = MAX_PATH;
        if (MsiGetPatchInfoExW(patchCode, targetProd, sidLen > 0 ? sidBuf.data() : nullptr, ctx, INSTALLPROPERTY_LOCALPACKAGE, lp, &lpLen) == ERROR_SUCCESS) {
            RecordMsiFile(lp, activeSet);
        }
    }

    // 3. Registry cross-check (Installer\UserData)
    EnumRegistryMsiLocalPackages(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData", cancelFlag, activeSet);
}

} // namespace

size_t ProbeActiveMsiPackageCount(bool isAdmin, const std::atomic<bool>& cancelFlag) {
    std::unordered_set<std::wstring> active;
    CollectActiveMsiPackages(isAdmin, cancelFlag, active);
    return active.size();
}

void CollectStaleTempFiles(
    const std::wstring& rootDir,
    int64_t minAgeSeconds,
    const std::atomic<bool>& cancelFlag,
    std::vector<CleanItem>& outItems,
    size_t maxItems) {
    CollectFilesImpl(rootDir, minAgeSeconds, cancelFlag, 0, 8, maxItems, false, sysclean::i18n::Text(L"超过安全时限的临时文件"), outItems);
}

void ScanSystemTemp(ScanContext& ctx, std::vector<RuleResult>& out) {
    std::wstring localApp = GetKnownFolder(FOLDERID_LocalAppData);
    std::wstring winDir = GetWindowsDir();

    // 1. User Temp (deduplicated)
    ctx.Report(sysclean::i18n::Text(L"正在扫描系统临时与缓存"), sysclean::i18n::Text(L"用户临时目录 (%TEMP%)"), 0.04);
    {
        RuleResult rule;
        rule.id = "user_temp";
        rule.category = CategoryId::SysTemp;
        rule.name = sysclean::i18n::Text(L"用户临时文件 (%TEMP%)");
        rule.description = sysclean::i18n::Text(L"仅清理超过 1 小时未修改的临时文件，避免影响正在运行的程序");
        rule.risk = RiskLevel::Safe;

        std::unordered_set<std::wstring> seenRoots;
        std::vector<std::wstring> tempRoots = {
            GetEnvVar(L"TEMP"),
            GetEnvVar(L"TMP"),
            JoinPath(localApp, L"Temp")
        };
        for (const auto& dir : tempRoots) {
            if (dir.empty() || !IsDirectoryRaw(dir)) continue;
            std::wstring canonical = dir;
            std::wstring longInput = ToLongPath(dir);
            DWORD needed = GetLongPathNameW(longInput.c_str(), nullptr, 0);
            if (needed > 0) {
                std::wstring expanded(static_cast<size_t>(needed), L'\0');
                DWORD written = GetLongPathNameW(longInput.c_str(), expanded.data(), needed);
                if (written > 0 && written < needed) {
                    expanded.resize(static_cast<size_t>(written));
                    canonical = std::move(expanded);
                }
            }
            std::wstring key = CanonicalKey(canonical);
            if (!seenRoots.insert(key).second) continue;
            CollectFilesImpl(dir, 3600, ctx.cancelFlag, 0, 8, 4000, false, sysclean::i18n::Text(L"超过 1 小时的用户临时文件"), rule.items);
        }
        FinalizeRule(ctx, std::move(rule), true, out);
    }

    if (ctx.cancelFlag.load()) return;

    // 2. Windows Temp
    ctx.Report(sysclean::i18n::Text(L"正在扫描系统临时与缓存"), sysclean::i18n::Text(L"Windows 系统临时目录"), 0.07);
    {
        RuleResult rule;
        rule.id = "win_temp";
        rule.category = CategoryId::SysTemp;
        rule.name = sysclean::i18n::Text(L"Windows 系统临时文件");
        rule.description = sysclean::i18n::Text(L"清理 C:\\Windows\\Temp 中超过 1 小时未修改的系统临时文件");
        rule.risk = RiskLevel::Safe;
        std::wstring wt = JoinPath(winDir, L"Temp");
        if (IsDirectoryRaw(wt)) {
            CollectFilesImpl(wt, 3600, ctx.cancelFlag, 0, 6, 3000, false, sysclean::i18n::Text(L"系统临时文件"), rule.items);
        }
        FinalizeRule(ctx, std::move(rule), true, out);
    }

    if (ctx.cancelFlag.load()) return;

    // 3. Explorer thumbnail & icon caches (only unlocked files!)
    ctx.Report(sysclean::i18n::Text(L"正在扫描系统临时与缓存"), sysclean::i18n::Text(L"资源管理器缩略图与图标缓存"), 0.10);
    {
        RuleResult rule;
        rule.id = "explorer_thumb_icon";
        rule.category = CategoryId::SysTemp;
        rule.name = sysclean::i18n::Text(L"缩略图与图标缓存");
        rule.description = sysclean::i18n::Text(L"清理未被资源管理器占用的旧 thumbcache / iconcache 数据库文件");
        rule.risk = RiskLevel::Safe;
        std::wstring expDir = JoinPath(localApp, L"Microsoft\\Windows\\Explorer");
        DWORD expAttrs = GetFileAttributesW(ToLongPath(expDir).c_str());
        if (expAttrs != INVALID_FILE_ATTRIBUTES && (expAttrs & FILE_ATTRIBUTE_DIRECTORY) &&
            !IsReparsePoint(expAttrs) && !IsCloudPlaceholder(expAttrs)) {
            std::wstring search = JoinPath(expDir, L"*.db");
            WIN32_FIND_DATAW wfd = {};
            FindGuard fg(FindFirstFileW(search.c_str(), &wfd));
            if (fg.valid()) {
                do {
                    if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                    if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) continue;
                    std::wstring name = ToLower(wfd.cFileName);
                    if (!StartsWithI(name, L"thumbcache_") && !StartsWithI(name, L"iconcache_")) continue;
                    std::wstring full = JoinPath(expDir, wfd.cFileName);
                    if (IsFileUnlockedForDelete(full)) {
                        CleanItem item;
                        item.path = full;
                        item.sizeBytes = CombineFileSize(wfd.nFileSizeHigh, wfd.nFileSizeLow);
                        item.lastModifiedUnix = FileTimeToUnixSeconds(wfd.ftLastWriteTime);
                        item.actionKind = ItemActionKind::RemoveFile;
                        item.detail = sysclean::i18n::Text(L"已释放句柄的旧缩略图/图标缓存");
                        if (!PopulateCleanItemIdentity(item, &ctx.cancelFlag)) continue;
                        rule.items.push_back(std::move(item));
                    }
                } while (FindNextFileW(fg, &wfd));
            }
        }
        FinalizeRule(ctx, std::move(rule), true, out);
    }

    if (ctx.cancelFlag.load()) return;

    // 4. GPU / DirectX Shader & Font Cache
    ctx.Report(sysclean::i18n::Text(L"正在扫描系统临时与缓存"), sysclean::i18n::Text(L"GPU 着色器与字体缓存"), 0.12);
    {
        RuleResult rule;
        rule.id = "gpu_font_shader_cache";
        rule.category = CategoryId::SysTemp;
        rule.name = sysclean::i18n::Text(L"DirectX / GPU 着色器与字体缓存");
        rule.description = sysclean::i18n::Text(L"可安全重建的显卡着色器编译缓存（NVIDIA/AMD/Intel/D3D）");
        rule.risk = RiskLevel::Safe;

        std::vector<std::wstring> shaderDirs = {
            JoinPath(localApp, L"D3DSCache"),
            JoinPath(localApp, L"NVIDIA\\DXCache"),
            JoinPath(localApp, L"NVIDIA\\GLCache"),
            JoinPath(localApp, L"AMD\\DxCache"),
            JoinPath(localApp, L"Intel\\ShaderCache")
        };
        for (const auto& dir : shaderDirs) {
            CollectDirectoryChildren(dir, 3600, ctx.cancelFlag, sysclean::i18n::Text(L"GPU 着色器缓存（可自动重建）"), rule.items);
        }
        std::wstring fontCache = JoinPath(winDir, L"ServiceProfiles\\LocalService\\AppData\\Local\\FontCache");
        if (IsDirectoryRaw(fontCache)) {
            CollectFilesImpl(fontCache, 86400, ctx.cancelFlag, 0, 2, 500, true, sysclean::i18n::Text(L"旧系统字体缓存"), rule.items);
        }
        FinalizeRule(ctx, std::move(rule), true, out);
    }

    if (ctx.cancelFlag.load()) return;

    // 5. Stale Prefetch (> 30 days)
    ctx.Report(sysclean::i18n::Text(L"正在扫描系统临时与缓存"), sysclean::i18n::Text(L"陈旧 Prefetch 预读取文件"), 0.14);
    {
        RuleResult rule;
        rule.id = "stale_prefetch";
        rule.category = CategoryId::SysTemp;
        rule.name = sysclean::i18n::Text(L"陈旧 Prefetch 预读取缓存");
        rule.description = sysclean::i18n::Text(L"超过 30 天未访问的 .pf 预读取记录（通常来自已卸载程序）");
        rule.risk = RiskLevel::Moderate;
        rule.requiresAdmin = true;
        std::wstring prefetchDir = JoinPath(winDir, L"Prefetch");
        if (IsDirectoryRaw(prefetchDir)) {
            CollectFilesImpl(prefetchDir, 30LL * 86400, ctx.cancelFlag, 0, 1, 1000, false, sysclean::i18n::Text(L"超过 30 天未更新的 Prefetch"), rule.items);
        }
        FinalizeRule(ctx, std::move(rule), false, out);
    }
}

void ScanWindowsDeep(ScanContext& ctx, std::vector<RuleResult>& out) {
    std::wstring winDir = GetWindowsDir();
    std::wstring sysRoot = GetSystemDriveRoot();
    std::wstring localApp = GetKnownFolder(FOLDERID_LocalAppData);
    std::wstring progData = GetKnownFolder(FOLDERID_ProgramData);

    // 1. Windows Update download cache
    ctx.Report(sysclean::i18n::Text(L"正在扫描 Windows 深层空间"), sysclean::i18n::Text(L"Windows 更新下载缓存"), 0.20);
    {
        RuleResult rule;
        rule.id = "wu_download_cache";
        rule.category = CategoryId::WinDeep;
        rule.name = sysclean::i18n::Text(L"Windows 更新下载缓存");
        rule.description = sysclean::i18n::Text(L"清理 SoftwareDistribution\\Download 中超过 24 小时的历史更新包");
        rule.risk = RiskLevel::Safe;
        rule.requiresAdmin = true;
        CollectDirectoryChildren(JoinPath(winDir, L"SoftwareDistribution\\Download"), 86400, ctx.cancelFlag, sysclean::i18n::Text(L"历史 Windows 更新安装包"), rule.items);
        FinalizeRule(ctx, std::move(rule), true, out);
    }

    if (ctx.cancelFlag.load()) return;

    // 2. Delivery Optimization cache
    ctx.Report(sysclean::i18n::Text(L"正在扫描 Windows 深层空间"), sysclean::i18n::Text(L"传递优化 P2P 缓存"), 0.23);
    {
        RuleResult rule;
        rule.id = "delivery_opt_cache";
        rule.category = CategoryId::WinDeep;
        rule.name = sysclean::i18n::Text(L"传递优化 (Delivery Optimization) 缓存");
        rule.description = sysclean::i18n::Text(L"释放系统为其他设备分发的更新缓存文件");
        rule.risk = RiskLevel::Safe;
        rule.requiresAdmin = true;
        CollectDirectoryChildren(
            JoinPath(winDir, L"ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Cache"),
            0, ctx.cancelFlag, sysclean::i18n::Text(L"传递优化缓存文件"), rule.items);
        FinalizeRule(ctx, std::move(rule), true, out);
    }

    if (ctx.cancelFlag.load()) return;

    // 3. WER crash dumps & CBS/DISM logs
    ctx.Report(sysclean::i18n::Text(L"正在扫描 Windows 深层空间"), sysclean::i18n::Text(L"崩溃转储、错误报告与系统日志"), 0.26);
    {
        RuleResult rule;
        rule.id = "wer_crash_logs";
        rule.category = CategoryId::WinDeep;
        rule.name = sysclean::i18n::Text(L"崩溃转储与系统诊断日志");
        rule.description = sysclean::i18n::Text(L"清理 CrashDumps、WER 报告、Minidump、LiveKernelReports 与旧 CBS/DISM 日志");
        rule.risk = RiskLevel::Safe;

        std::vector<std::wstring> crashDirs = {
            JoinPath(localApp, L"CrashDumps"),
            JoinPath(localApp, L"Microsoft\\Windows\\WER\\ReportArchive"),
            JoinPath(localApp, L"Microsoft\\Windows\\WER\\ReportQueue"),
            JoinPath(progData, L"Microsoft\\Windows\\WER\\ReportArchive"),
            JoinPath(progData, L"Microsoft\\Windows\\WER\\ReportQueue"),
            JoinPath(winDir, L"Minidump"),
            JoinPath(winDir, L"LiveKernelReports")
        };
        for (const auto& dir : crashDirs) {
            CollectDirectoryChildren(dir, 0, ctx.cancelFlag, sysclean::i18n::Text(L"崩溃转储或错误报告"), rule.items);
        }

        std::wstring memDmp = JoinPath(winDir, L"MEMORY.DMP");
        if (PathExistsRaw(memDmp)) {
            WIN32_FILE_ATTRIBUTE_DATA fad = {};
            if (GetFileAttributesExW(memDmp.c_str(), GetFileExInfoStandard, &fad) &&
                !(fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
                !IsReparsePoint(fad.dwFileAttributes) &&
                !IsCloudPlaceholder(fad.dwFileAttributes)) {
                CleanItem item;
                item.path = memDmp;
                item.sizeBytes = CombineFileSize(fad.nFileSizeHigh, fad.nFileSizeLow);
                item.lastModifiedUnix = FileTimeToUnixSeconds(fad.ftLastWriteTime);
                item.actionKind = ItemActionKind::RemoveFile;
                item.detail = sysclean::i18n::Text(L"蓝屏完整内存转储文件");
                if (PopulateCleanItemIdentity(item, &ctx.cancelFlag)) {
                    rule.items.push_back(std::move(item));
                }
            }
        }

        // Unlocked CBS/DISM logs
        for (const auto& sub : {L"Logs\\CBS", L"Logs\\DISM"}) {
            std::wstring logDir = JoinPath(winDir, sub);
            if (!IsDirectoryRaw(logDir)) continue;
            CollectFilesImpl(logDir, 86400, ctx.cancelFlag, 0, 1, 500, true, sysclean::i18n::Text(L"历史系统维护日志 (.log/.cab)"), rule.items);
        }
        FinalizeRule(ctx, std::move(rule), true, out);
    }

    if (ctx.cancelFlag.load()) return;

    // 4. Orphan Windows\Installer MSI/MSP detector via native msi.dll
    ctx.Report(sysclean::i18n::Text(L"正在扫描 Windows 深层空间"), sysclean::i18n::Text(L"孤立 Windows Installer 安装包 (msi.dll)"), 0.30);
    {
        RuleResult rule;
        rule.id = "orphan_msi_cache";
        rule.category = CategoryId::WinDeep;
        rule.name = sysclean::i18n::Text(L"孤立 Windows\\Installer 安装包");
        rule.description = sysclean::i18n::Text(L"通过原生 msi.dll 与注册表双重校验，仅列出未被任何产品或补丁引用的旧 .msi/.msp");
        rule.risk = RiskLevel::Moderate;
        rule.requiresAdmin = true;

        std::unordered_set<std::wstring> activeMsi;
        if (ctx.isAdmin) {
            CollectActiveMsiPackages(ctx.isAdmin, ctx.cancelFlag, activeMsi);
        }

        // Safety gate: only scan C:\Windows\Installer when elevated and MSI DB enumeration looks complete
        if (ctx.isAdmin && activeMsi.size() >= 5) {
            std::wstring installerDir = JoinPath(winDir, L"Installer");
            DWORD instAttrs = GetFileAttributesW(ToLongPath(installerDir).c_str());
            if (instAttrs != INVALID_FILE_ATTRIBUTES && (instAttrs & FILE_ATTRIBUTE_DIRECTORY) &&
                !IsReparsePoint(instAttrs) && !IsCloudPlaceholder(instAttrs)) {
                std::wstring search = JoinPath(installerDir, L"*");
                WIN32_FIND_DATAW wfd = {};
                FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH));
                if (fg.valid()) {
                    do {
                        if (ctx.cancelFlag.load(std::memory_order_relaxed)) break;
                        if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                        if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) continue;
                        std::wstring name = wfd.cFileName;
                        std::wstring ext = GetExtensionLower(name);
                        if (ext != L".msi" && ext != L".msp") continue;
                        if (AgeSeconds(wfd.ftLastWriteTime) < 7LL * 86400) continue;

                        std::wstring full = JoinPath(installerDir, name);
                        std::wstring keyFull = CanonicalKey(full);
                        std::wstring keyName = ToLower(name);
                        if (activeMsi.count(keyFull) == 0 && activeMsi.count(keyName) == 0) {
                            CleanItem item;
                            item.path = full;
                            item.sizeBytes = CombineFileSize(wfd.nFileSizeHigh, wfd.nFileSizeLow);
                            item.lastModifiedUnix = FileTimeToUnixSeconds(wfd.ftLastWriteTime);
                            item.actionKind = ItemActionKind::RemoveFile;
                            item.detail = sysclean::i18n::Text(L"未被任何已注册 MSI 产品或补丁引用（建议确认后清理）");
                            if (!PopulateCleanItemIdentity(item, &ctx.cancelFlag)) continue;
                            rule.items.push_back(std::move(item));
                        }
                    } while (FindNextFileW(fg, &wfd));
                }
            }
        }
        FinalizeRule(ctx, std::move(rule), false, out);
    }

    if (ctx.cancelFlag.load()) return;

    // 5. Windows.old / upgrade temp dirs
    ctx.Report(sysclean::i18n::Text(L"正在扫描 Windows 深层空间"), sysclean::i18n::Text(L"旧系统备份与升级残留"), 0.34);
    {
        RuleResult rule;
        rule.id = "windows_old_upgrade";
        rule.category = CategoryId::WinDeep;
        rule.name = sysclean::i18n::Text(L"Windows.old 与升级残留目录");
        rule.description = sysclean::i18n::Text(L"删除后将无法回退到上一个 Windows 版本，但通常可释放数 GB 至数十 GB 空间");
        rule.risk = RiskLevel::DeepSystem;
        rule.requiresAdmin = true;

        for (const auto& folder : {L"Windows.old", L"$WINDOWS.~BT", L"$WINDOWS.~WS"}) {
            std::wstring p = JoinPath(sysRoot, folder);
            if (!IsDirectoryRaw(p)) continue;
            TreeStats st = MeasureDirectoryTree(p, ctx.cancelFlag, 10, 40000);
            if (!st.hitLimit && !ctx.cancelFlag.load() && st.totalBytes > 0) {
                CleanItem item;
                item.path = p;
                item.sizeBytes = st.totalBytes;
                item.lastModifiedUnix = st.newestWriteUnix;
                item.actionKind = ItemActionKind::DeleteDirectoryTree;
                item.detail = sysclean::i18n::Text(L"Windows 升级历史备份，清理后不可回退旧版本");
                if (!PopulateCleanItemIdentity(item, &ctx.cancelFlag)) continue;
                rule.items.push_back(std::move(item));
            }
        }
        FinalizeRule(ctx, std::move(rule), false, out);
    }

    if (ctx.cancelFlag.load()) return;

    // 6. WinSxS component store cleanup via DISM
    ctx.Report(sysclean::i18n::Text(L"正在扫描 Windows 深层空间"), sysclean::i18n::Text(L"WinSxS 组件存储空间"), 0.36);
    {
        RuleResult rule;
        rule.id = "winsxs_cleanup";
        rule.category = CategoryId::WinDeep;
        rule.name = sysclean::i18n::Text(L"WinSxS 旧组件存储清理 (DISM)");
        rule.description = sysclean::i18n::Text(L"调用官方 DISM /StartComponentCleanup 移除已被替代的系统更新组件（耗时约 1-5 分钟）");
        rule.risk = RiskLevel::DeepSystem;
        rule.requiresAdmin = true;

        uint64_t pendingBytes = 0;
        for (const auto& sub : {L"WinSxS\\Temp\\PendingDeletes", L"WinSxS\\Backup"}) {
            std::wstring p = JoinPath(winDir, sub);
            if (IsDirectoryRaw(p)) {
                pendingBytes += MeasureDirectoryTree(p, ctx.cancelFlag, 6, 8000).totalBytes;
            }
        }
        if (pendingBytes > 0 || ctx.isAdmin) {
            CleanItem item;
            item.path = L"dism.exe /Online /Cleanup-Image /StartComponentCleanup";
            item.sizeBytes = pendingBytes;
            item.actionKind = ItemActionKind::RunSystemCommand;
            item.detail = sysclean::i18n::Text(L"参考可回收基准空间；实际释放量由 Windows DISM 计算");
            rule.items.push_back(std::move(item));
        }
        FinalizeRule(ctx, std::move(rule), false, out);
    }

    if (ctx.cancelFlag.load()) return;

    // 7. Hibernation file (hiberfil.sys)
    ctx.Report(sysclean::i18n::Text(L"正在扫描 Windows 深层空间"), sysclean::i18n::Text(L"系统休眠文件 (hiberfil.sys)"), 0.38);
    {
        RuleResult rule;
        rule.id = "hiberfil_release";
        rule.category = CategoryId::WinDeep;
        rule.name = sysclean::i18n::Text(L"系统休眠文件 (hiberfil.sys)");
        rule.description = sysclean::i18n::Text(L"执行 powercfg /h off 关闭休眠与快速启动以释放完整休眠镜像空间");
        rule.risk = RiskLevel::DeepSystem;
        rule.requiresAdmin = true;

        std::wstring hiberPath = JoinPath(sysRoot, L"hiberfil.sys");
        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileW(hiberPath.c_str(), &wfd));
        if (fg.valid()) {
            uint64_t sz = CombineFileSize(wfd.nFileSizeHigh, wfd.nFileSizeLow);
            if (sz > 0) {
                CleanItem item;
                item.path = L"powercfg.exe /h off";
                item.sizeBytes = sz;
                item.actionKind = ItemActionKind::RunSystemCommand;
                item.detail = sysclean::i18n::Text(L"关闭系统休眠与快速启动以完整释放 hiberfil.sys 空间");
                rule.items.push_back(std::move(item));
            }
        }
        FinalizeRule(ctx, std::move(rule), false, out);
    }
}

} // namespace sysclean::scanners
