#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace sysclean {

enum class CategoryId : int {
    SysTemp = 0,
    WinDeep = 1,
    InstallLeftovers = 2,
    RegistryLeftovers = 3,
    BrokenShortcuts = 4,
    AppCaches = 5,
    DevCaches = 6,
    Count = 7
};

enum class RiskLevel : int {
    Safe = 0,
    Moderate = 1,
    DeepSystem = 2
};

enum class ItemActionKind : int {
    RemoveFile = 0,
    DeleteDirectoryTree = 1,
    ClearDirectoryContents = 2,
    EmptyRecycleBin = 3,
    DeleteRegistryKey = 4,
    DeleteRegistryValue = 5,
    RunSystemCommand = 6
};

struct CategoryMeta {
    CategoryId id;
    const char* slug;
    const wchar_t* title;
    const wchar_t* subtitle;
};

inline const CategoryMeta kCategories[static_cast<int>(CategoryId::Count)] = {
    {CategoryId::SysTemp, "sys_temp", L"系统临时与缓存", L"用户与系统临时文件、缩略图、着色器缓存与旧预读取文件"},
    {CategoryId::WinDeep, "win_deep", L"Windows 深层空间", L"更新下载、传递优化、转储日志、孤立 MSI 与系统组件"},
    {CategoryId::InstallLeftovers, "install_leftovers", L"安装残留与孤立配置", L"卸载遗留空壳目录、孤立 AppData 与安装包解压缓存"},
    {CategoryId::RegistryLeftovers, "registry_leftovers", L"残留注册表与配置项", L"失效卸载项、死链自启、App Paths、MuiCache 与空键"},
    {CategoryId::BrokenShortcuts, "broken_shortcuts", L"无效快捷方式", L"桌面、开始菜单、最近文档中指向已删除目标的 .lnk/.url"},
    {CategoryId::AppCaches, "app_caches", L"浏览器与软件缓存", L"Chromium/Firefox/VS Code/通讯软件纯缓存（保留账号数据）"},
    {CategoryId::DevCaches, "dev_caches", L"开发与包管理缓存", L"WinGet、pip、npm、NuGet、Yarn、Cargo 与 Go 构建缓存"}
};

inline const CategoryMeta& GetCategoryMeta(CategoryId id) {
    int idx = static_cast<int>(id);
    if (idx < 0 || idx >= static_cast<int>(CategoryId::Count)) {
        return kCategories[0];
    }
    return kCategories[idx];
}

inline bool TryParseCategorySlug(std::string_view slug, CategoryId& out) {
    for (const auto& meta : kCategories) {
        if (slug == meta.slug) {
            out = meta.id;
            return true;
        }
    }
    return false;
}

struct CleanItem {
    std::wstring path;
    std::wstring valueName;
    std::wstring detail;
    uint64_t sizeBytes = 0;
    uint64_t lastModifiedUnix = 0;
    ItemActionKind actionKind = ItemActionKind::RemoveFile;
    bool selected = false;
    bool cleaned = false;
    uint32_t volumeSerial = 0;
    uint64_t fileIndex = 0;
    uint64_t writeTimeRaw = 0;
    uint64_t creationTimeRaw = 0;
    bool hasIdentity = false;
    // Immutable scan-time children, shared by UI and worker copies.
    std::shared_ptr<const std::vector<CleanItem>> children;
    size_t excludedChildren = 0;
};

struct RuleResult {
    std::string id;
    CategoryId category = CategoryId::SysTemp;
    std::wstring name;
    std::wstring description;
    RiskLevel risk = RiskLevel::Safe;
    bool requiresAdmin = false;
    bool lockedByPrivilege = false;
    bool expanded = false;
    std::vector<CleanItem> items;

    uint64_t TotalBytes() const {
        uint64_t sum = 0;
        for (const auto& item : items) {
            sum += item.sizeBytes;
        }
        return sum;
    }

    uint64_t SelectedBytes() const {
        uint64_t sum = 0;
        for (const auto& item : items) {
            if (item.selected) sum += item.sizeBytes;
        }
        return sum;
    }

    size_t SelectedCount() const {
        size_t count = 0;
        for (const auto& item : items) {
            if (item.selected) ++count;
        }
        return count;
    }

    // 0 = none, 1 = partial, 2 = all
    int CheckState() const {
        if (items.empty()) return 0;
        size_t sel = SelectedCount();
        if (sel == 0) return 0;
        if (sel == items.size()) return 2;
        return 1;
    }
};

struct ScanReport {
    size_t itemsSkippedProtected = 0;
    std::wstring protectionError;
    bool isAdmin = false;
    double durationSeconds = 0.0;
    uint64_t driveTotalBytes = 0;
    uint64_t driveFreeBytes = 0;
    std::vector<RuleResult> rules;

    uint64_t TotalDiscoveredBytes() const {
        uint64_t sum = 0;
        for (const auto& r : rules) sum += r.TotalBytes();
        return sum;
    }

    uint64_t TotalSelectedBytes() const {
        uint64_t sum = 0;
        for (const auto& r : rules) sum += r.SelectedBytes();
        return sum;
    }

    size_t TotalDiscoveredItems() const {
        size_t count = 0;
        for (const auto& r : rules) count += r.items.size();
        return count;
    }

    size_t TotalSelectedItems() const {
        size_t count = 0;
        for (const auto& r : rules) count += r.SelectedCount();
        return count;
    }

    uint64_t CategoryTotalBytes(CategoryId cat) const {
        uint64_t sum = 0;
        for (const auto& r : rules) {
            if (r.category == cat) sum += r.TotalBytes();
        }
        return sum;
    }

    uint64_t CategorySelectedBytes(CategoryId cat) const {
        uint64_t sum = 0;
        for (const auto& r : rules) {
            if (r.category == cat) sum += r.SelectedBytes();
        }
        return sum;
    }

    size_t CategoryItemCount(CategoryId cat) const {
        size_t count = 0;
        for (const auto& r : rules) {
            if (r.category == cat) count += r.items.size();
        }
        return count;
    }

    int CategoryCheckState(CategoryId cat) const {
        size_t total = 0;
        size_t sel = 0;
        for (const auto& r : rules) {
            if (r.category == cat && !r.lockedByPrivilege) {
                total += r.items.size();
                sel += r.SelectedCount();
            }
        }
        if (total == 0 || sel == 0) return 0;
        if (sel == total) return 2;
        return 1;
    }

    bool HasSelectedRisk(RiskLevel minRisk) const {
        for (const auto& r : rules) {
            if (static_cast<int>(r.risk) >= static_cast<int>(minRisk) && r.SelectedCount() > 0) {
                return true;
            }
        }
        return false;
    }
};

struct CleanOptions {
    bool useRecycleBin = false;
    bool dryRun = false;
    bool backupRegistry = true;
    std::wstring backupDirectory;
};

struct CleanReport {
    size_t itemsSkippedProtected = 0;
    size_t itemsSkippedProtectedAtClean = 0;
    size_t itemsSkippedChanged = 0;
    uint64_t bytesFreed = 0;
    uint64_t bytesEstimatedFreed = 0;
    uint64_t bytesRecycled = 0;
    size_t itemsCleaned = 0;
    size_t itemsRecycled = 0;
    size_t itemsSkippedLocked = 0;
    size_t itemsSkippedUnsupported = 0;
    size_t errorsCount = 0;
    bool cancelled = false;
    double durationSeconds = 0.0;
    std::wstring registryBackupFile;
    std::vector<std::wstring> notes;
};

struct ProgressEvent {
    std::wstring phase;
    std::wstring currentTarget;
    double progress01 = 0.0;
    uint64_t liveBytes = 0;
    size_t processedCount = 0;
    size_t totalCount = 0;
    int activeCategory = -1;       // 0..6 during category scan
    uint8_t categoryState[static_cast<int>(CategoryId::Count)] = {}; // 0 = pending, 1 = active, 2 = done
    uint64_t categoryBytes[static_cast<int>(CategoryId::Count)] = {};
    size_t categoryItems[static_cast<int>(CategoryId::Count)] = {};
};

using ProgressCallback = std::function<void(
    const std::wstring& phase,
    const std::wstring& currentTarget,
    double progress01,
    uint64_t discoveredOrFreedBytes)>;

using DetailedProgressCallback = std::function<void(const ProgressEvent&)>;

} // namespace sysclean
