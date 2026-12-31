#include "ui/i18n.hpp"
#include <algorithm>
#include "engine/protected_cleanup.hpp"
#include "engine/history.hpp"
#include "sysclean/engine.hpp"
#include "sysclean/capi.h"
#include "engine/category_filter.hpp"
#include "engine/installed_index.hpp"
#include "engine/scanners.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <knownfolders.h>

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <sstream>

namespace sysclean {

using namespace util;

namespace {

bool ShouldRunCategory(CategoryId id, const std::set<CategoryId>& filter) {
    return filter.empty() || filter.count(id) > 0;
}

std::string ActionKindSlug(ItemActionKind k) {
    switch (k) {
        case ItemActionKind::RemoveFile: return "delete_file";
        case ItemActionKind::DeleteDirectoryTree: return "delete_dir";
        case ItemActionKind::ClearDirectoryContents: return "clear_dir";
        case ItemActionKind::EmptyRecycleBin: return "empty_recycle_bin";
        case ItemActionKind::DeleteRegistryKey: return "delete_reg_key";
        case ItemActionKind::DeleteRegistryValue: return "delete_reg_value";
        case ItemActionKind::RunSystemCommand: return "run_command";
    }
    return "unknown";
}

std::string RiskSlug(RiskLevel r) {
    switch (r) {
        case RiskLevel::Safe: return "safe";
        case RiskLevel::Moderate: return "moderate";
        case RiskLevel::DeepSystem: return "deep_system";
    }
    return "safe";
}


CategoryParseResult ParseCategoryCsv(const char* csv) {
    return ValidateAndParseCategoryCsv(csv ? std::string_view(csv) : std::string_view{}, true);
}

char* DuplicateUtf8CString(const std::string& s) {
    char* ptr = static_cast<char*>(std::malloc(s.size() + 1));
    if (!ptr) return nullptr;
    std::memcpy(ptr, s.c_str(), s.size() + 1);
    return ptr;
}

} // namespace

bool Engine::IsRunningAsAdmin() {
    BOOL isAdmin = FALSE;
    PSID adminGroup = nullptr;
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&ntAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminGroup)) {
        CheckTokenMembership(nullptr, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }
    return isAdmin != FALSE;
}

std::wstring Engine::DefaultBackupDirectory() {
    std::wstring localApp = GetKnownFolder(FOLDERID_LocalAppData);
    if (localApp.empty()) localApp = GetEnvVar(L"TEMP");
    return JoinPath(localApp, L"SysClean\\Backups");
}

ScanReport Engine::Scan(
    std::atomic<bool>& cancelFlag,
    ProgressCallback onProgress,
    const std::set<CategoryId>& filterCategories,
    DetailedProgressCallback onDetailedProgress) {
    auto t0 = std::chrono::steady_clock::now();

    ScanReport report;
    report.isAdmin = IsRunningAsAdmin();

    // Query system drive space
    std::wstring sysRoot = GetSystemDriveRoot();
    ULARGE_INTEGER freeBytesAvail = {};
    ULARGE_INTEGER totalBytes = {};
    if (GetDiskFreeSpaceExW(sysRoot.c_str(), &freeBytesAvail, &totalBytes, nullptr)) {
        report.driveFreeBytes = freeBytesAvail.QuadPart;
        report.driveTotalBytes = totalBytes.QuadPart;
    }

    ProtectionPolicy policy;
    if(!policy.Load(report.protectionError)){
        if(onProgress) onProgress(sysclean::i18n::Text(L"白名单读取失败"),report.protectionError,1,0);
        return report;
    }
    ProgressEvent ev;
    ev.totalCount = static_cast<size_t>(CategoryId::Count);

    auto emitProgress = [&](const std::wstring& phase, const std::wstring& target, double p01, uint64_t bytes) {
        ev.phase = phase;
        ev.currentTarget = target;
        ev.progress01 = p01;
        ev.liveBytes = bytes;
        if (onProgress) onProgress(phase, target, p01, bytes);
        if (onDetailedProgress) onDetailedProgress(ev);
    };

    emitProgress(sysclean::i18n::Text(L"正在建立已安装软件指纹索引"), sysclean::i18n::Text(L"枚举卸载列表、服务、UWP 与开始菜单..."), 0.02, 0);

    InstalledSoftwareIndex index;
    if (ShouldRunCategory(CategoryId::InstallLeftovers, filterCategories) || filterCategories.empty()) {
        index.Build();
    }

    scanners::ScanContext ctx{
        report.isAdmin,
        index,
        cancelFlag,
        [&](const std::wstring& phase, const std::wstring& target, double p01, uint64_t bytes) {
            emitProgress(phase, target, p01, bytes);
        },
        0
    };

    auto runCategory = [&](CategoryId catId, auto fn) {
        int idx = static_cast<int>(catId);
        if (!ShouldRunCategory(catId, filterCategories)) {
            ev.categoryState[idx] = 2;
            ++ev.processedCount;
            return;
        }
        if (cancelFlag.load()) return;
        ev.activeCategory = idx;
        ev.categoryState[idx] = 1;
        emitProgress(std::wstring(sysclean::i18n::Text(L"正在搜索: ")) + sysclean::i18n::Text(GetCategoryMeta(catId).title), sysclean::i18n::Text(L"准备扫描..."), ev.progress01, ctx.runningBytes);

        size_t beforeRules = report.rules.size();
        fn(ctx, report.rules);
        for(size_t i=beforeRules;i<report.rules.size();++i)
            FilterProtected(report.rules[i],policy,report.itemsSkippedProtected,cancelFlag);
        std::erase_if(report.rules,[](const RuleResult& rule){return rule.items.empty();});
        uint64_t catBytes = 0;
        size_t catItems = 0;
        for (size_t ri = beforeRules; ri < report.rules.size(); ++ri) {
            catBytes += report.rules[ri].TotalBytes();
            catItems += report.rules[ri].items.size();
        }
        ev.categoryBytes[idx] = catBytes;
        ev.categoryItems[idx] = catItems;
        ev.categoryState[idx] = 2;
        ++ev.processedCount;
        emitProgress(std::wstring(sysclean::i18n::Text(L"已完成: ")) + sysclean::i18n::Text(GetCategoryMeta(catId).title),
                     FormatBytes(catBytes) + L" · " + FormatCount(catItems) + sysclean::i18n::Text(L" 项"),
                     static_cast<double>(ev.processedCount) / static_cast<double>(ev.totalCount),
                     ctx.runningBytes);
    };

    runCategory(CategoryId::SysTemp, scanners::ScanSystemTemp);
    runCategory(CategoryId::WinDeep, scanners::ScanWindowsDeep);
    runCategory(CategoryId::InstallLeftovers, scanners::ScanInstallLeftovers);
    runCategory(CategoryId::RegistryLeftovers, scanners::ScanRegistryLeftovers);
    runCategory(CategoryId::BrokenShortcuts, scanners::ScanBrokenShortcuts);
    runCategory(CategoryId::AppCaches, scanners::ScanAppCaches);
    runCategory(CategoryId::DevCaches, scanners::ScanDevCaches);

    auto t1 = std::chrono::steady_clock::now();
    report.durationSeconds = std::chrono::duration<double>(t1 - t0).count();
    ev.activeCategory = -1;

    emitProgress(
        cancelFlag.load() ? sysclean::i18n::Text(L"扫描已取消") : sysclean::i18n::Text(L"深度扫描完成"),
        sysclean::i18n::Text(L"共发现 ") + FormatCount(report.TotalDiscoveredItems()) + sysclean::i18n::Text(L" 项"),
        1.0,
        report.TotalDiscoveredBytes());
    return report;
}

std::string Engine::ToJson(const ScanReport& report) {
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"itemsSkippedProtected\": " << report.itemsSkippedProtected << ",\n";
    oss << "  \"protectionError\": \"" << JsonEscape(WideToUtf8(report.protectionError)) << "\",\n";
    oss << "  \"isAdmin\": " << (report.isAdmin ? "true" : "false") << ",\n";
    oss << "  \"durationSeconds\": " << report.durationSeconds << ",\n";
    oss << "  \"driveTotalBytes\": " << report.driveTotalBytes << ",\n";
    oss << "  \"driveFreeBytes\": " << report.driveFreeBytes << ",\n";
    oss << "  \"totalDiscoveredBytes\": " << report.TotalDiscoveredBytes() << ",\n";
    oss << "  \"totalSelectedBytes\": " << report.TotalSelectedBytes() << ",\n";
    oss << "  \"totalDiscoveredItems\": " << report.TotalDiscoveredItems() << ",\n";
    oss << "  \"categories\": [\n";
    for (int i = 0; i < static_cast<int>(CategoryId::Count); ++i) {
        auto id = static_cast<CategoryId>(i);
        const auto& meta = GetCategoryMeta(id);
        oss << "    { \"id\": \"" << meta.slug << "\", \"title\": \"" << JsonEscape(WideToUtf8(meta.title))
            << "\", \"totalBytes\": " << report.CategoryTotalBytes(id)
            << ", \"itemCount\": " << report.CategoryItemCount(id) << " }"
            << (i + 1 < static_cast<int>(CategoryId::Count) ? "," : "") << "\n";
    }
    oss << "  ],\n";
    oss << "  \"rules\": [\n";
    for (size_t i = 0; i < report.rules.size(); ++i) {
        const auto& r = report.rules[i];
        oss << "    {\n";
        oss << "      \"id\": \"" << JsonEscape(r.id) << "\",\n";
        oss << "      \"category\": \"" << GetCategoryMeta(r.category).slug << "\",\n";
        oss << "      \"name\": \"" << JsonEscape(WideToUtf8(r.name)) << "\",\n";
        oss << "      \"risk\": \"" << RiskSlug(r.risk) << "\",\n";
        oss << "      \"requiresAdmin\": " << (r.requiresAdmin ? "true" : "false") << ",\n";
        oss << "      \"lockedByPrivilege\": " << (r.lockedByPrivilege ? "true" : "false") << ",\n";
        oss << "      \"totalBytes\": " << r.TotalBytes() << ",\n";
        oss << "      \"itemCount\": " << r.items.size() << ",\n";
        oss << "      \"sampleItems\": [\n";
        size_t limit = std::min<size_t>(r.items.size(), 10);
        for (size_t j = 0; j < limit; ++j) {
            const auto& it = r.items[j];
            oss << "        { \"path\": \"" << JsonEscape(WideToUtf8(it.path))
                << "\", \"action\": \"" << ActionKindSlug(it.actionKind)
                << "\", \"sizeBytes\": " << it.sizeBytes
                << ", \"selected\": " << (it.selected ? "true" : "false")
                << ", \"detail\": \"" << JsonEscape(WideToUtf8(it.detail)) << "\" }"
                << (j + 1 < limit ? "," : "") << "\n";
        }
        oss << "      ]\n";
        oss << "    }" << (i + 1 < report.rules.size() ? "," : "") << "\n";
    }
    oss << "  ]\n";
    oss << "}\n";
    return oss.str();
}

std::string Engine::ToJson(const CleanReport& report) {
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"bytesFreed\": " << report.bytesFreed << ",\n";
    oss << "  \"bytesEstimatedFreed\": " << report.bytesEstimatedFreed << ",\n";
    oss << "  \"bytesRecycled\": " << report.bytesRecycled << ",\n";
    oss << "  \"itemsCleaned\": " << report.itemsCleaned << ",\n";
    oss << "  \"itemsRecycled\": " << report.itemsRecycled << ",\n";
    oss << "  \"itemsSkippedProtected\": " << report.itemsSkippedProtected << ",\n";
    oss << "  \"itemsSkippedProtectedAtClean\": " << report.itemsSkippedProtectedAtClean << ",\n";
    oss << "  \"itemsSkippedChanged\": " << report.itemsSkippedChanged << ",\n";
    oss << "  \"itemsSkippedLocked\": " << report.itemsSkippedLocked << ",\n";
    oss << "  \"itemsSkippedUnsupported\": " << report.itemsSkippedUnsupported << ",\n";
    oss << "  \"errorsCount\": " << report.errorsCount << ",\n";
    oss << "  \"cancelled\": " << (report.cancelled ? "true" : "false") << ",\n";
    oss << "  \"durationSeconds\": " << report.durationSeconds << ",\n";
    oss << "  \"registryBackupFile\": \"" << JsonEscape(WideToUtf8(report.registryBackupFile)) << "\",\n";
    oss << "  \"notes\": [";
    for (size_t i = 0; i < report.notes.size(); ++i) {
        if (i > 0) oss << ", ";
        oss << "\"" << JsonEscape(WideToUtf8(report.notes[i])) << "\"";
    }
    oss << "]\n";
    oss << "}\n";
    return oss.str();
}

} // namespace sysclean

// ---------- C-ABI exports ----------
extern "C" {

SYSCLEAN_API char* sysclean_scan_json(const char* categoryFilterCsv) {
    auto parsed = sysclean::ParseCategoryCsv(categoryFilterCsv);
    if (!parsed.ok) {
        return sysclean::DuplicateUtf8CString(
            sysclean::BuildCliOrApiErrorJson("invalid_category", parsed.errorMessage, parsed.invalidTokens));
    }

    sysclean::Engine engine;
    std::atomic<bool> cancel{false};
    auto report = engine.Scan(cancel, nullptr, parsed.categories);
    if (!report.protectionError.empty()) {
        return sysclean::DuplicateUtf8CString(
            sysclean::BuildCliOrApiErrorJson("policy_error", sysclean::util::WideToUtf8(report.protectionError)));
    }
    return sysclean::DuplicateUtf8CString(sysclean::Engine::ToJson(report));
}

SYSCLEAN_API char* sysclean_clean_json(const char* categoryFilterCsv, int flags) {
    auto parsed = sysclean::ParseCategoryCsv(categoryFilterCsv);
    if (!parsed.ok) {
        return sysclean::DuplicateUtf8CString(
            sysclean::BuildCliOrApiErrorJson("invalid_category", parsed.errorMessage, parsed.invalidTokens));
    }
    if ((flags & ~0x7) != 0) {
        return sysclean::DuplicateUtf8CString(
            sysclean::BuildCliOrApiErrorJson("invalid_flags", "Unsupported flags bit(s) in sysclean_clean_json."));
    }

    const bool includeModerate = (flags & 1) != 0;
    const bool useRecycleBin = (flags & 2) != 0;
    const bool dryRun = (flags & 4) != 0;

    sysclean::Engine engine;
    std::atomic<bool> cancel{false};
    auto report = engine.Scan(cancel, nullptr, parsed.categories);
    if(!report.protectionError.empty())
        return sysclean::DuplicateUtf8CString(sysclean::BuildCliOrApiErrorJson("policy_error",sysclean::util::WideToUtf8(report.protectionError)));
    for (auto& rule : report.rules) {
        if (rule.lockedByPrivilege) continue;
        bool want = (rule.risk == sysclean::RiskLevel::Safe) ||
                    (includeModerate && rule.risk == sysclean::RiskLevel::Moderate);
        for (auto& item : rule.items) {
            item.selected = want;
        }
    }
    sysclean::CleanOptions opts;
    opts.useRecycleBin = useRecycleBin;
    opts.dryRun = dryRun;
    opts.backupRegistry = true;
    auto cleanRep = engine.Clean(report, opts, cancel, nullptr);
    return sysclean::DuplicateUtf8CString(sysclean::Engine::ToJson(cleanRep));
}

SYSCLEAN_API void sysclean_free_string(char* ptr) {
    std::free(ptr);
}

} // extern "C"
