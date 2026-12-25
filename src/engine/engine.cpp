#include "sysclean/engine.hpp"
#include "sysclean/capi.h"
#include "engine/installed_index.hpp"
#include "engine/scanners.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <knownfolders.h>
#include <shellapi.h>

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

bool DeleteBatchToRecycleBin(
    const std::vector<std::wstring>& paths,
    uint64_t estimatedBytes,
    CleanReport& outReport) {
    if (paths.empty()) return true;

    std::wstring multi;
    for (const auto& p : paths) {
        multi += NormalizeSlashes(TrimTrailingSlash(p));
        multi.push_back(L'\0');
    }
    // Double-null terminator strictly required by SHFileOperationW
    multi.push_back(L'\0');

    SHFILEOPSTRUCTW op = {};
    op.wFunc = FO_DELETE;
    op.pFrom = multi.c_str();
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT;
    int rc = SHFileOperationW(&op);
    if (rc == 0 && !op.fAnyOperationsAborted) {
        outReport.bytesFreed += estimatedBytes;
        outReport.itemsCleaned += paths.size();
        return true;
    }
    return false;
}

std::wstring FormatElapsedZh(uint64_t seconds) {
    if (seconds < 60) {
        return std::to_wstring(seconds) + L" 秒";
    }
    return std::to_wstring(seconds / 60) + L" 分 " + std::to_wstring(seconds % 60) + L" 秒";
}

bool RunHiddenCommand(
    const std::wstring& cmdLine,
    const std::atomic<bool>& cancelFlag,
    DWORD& outExitCode,
    const std::function<void(uint64_t elapsedSeconds)>& onTick = nullptr) {
    outExitCode = static_cast<DWORD>(-1);
    std::wstring mutableCmd = cmdLine;
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi = {};

    if (!CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        return false;
    }

    ULONGLONG startMs = GetTickCount64();
    uint64_t lastReportedSec = 0;

    while (true) {
        DWORD wait = WaitForSingleObject(pi.hProcess, 100);
        if (wait == WAIT_OBJECT_0) {
            GetExitCodeProcess(pi.hProcess, &outExitCode);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return true;
        }
        if (cancelFlag.load(std::memory_order_relaxed)) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 1000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return false;
        }
        if (onTick) {
            uint64_t elapsedSec = (GetTickCount64() - startMs) / 1000ULL;
            if (elapsedSec > lastReportedSec) {
                lastReportedSec = elapsedSec;
                onTick(elapsedSec);
            }
        }
    }
}

std::set<CategoryId> ParseCategoryCsv(const char* csv) {
    std::set<CategoryId> out;
    if (!csv || csv[0] == '\0') return out;
    std::string_view sv(csv);
    size_t start = 0;
    while (start < sv.size()) {
        size_t comma = sv.find(',', start);
        std::string_view token = (comma == std::string_view::npos) ? sv.substr(start) : sv.substr(start, comma - start);
        CategoryId cat = CategoryId::SysTemp;
        if (TryParseCategorySlug(token, cat)) {
            out.insert(cat);
        }
        if (comma == std::string_view::npos) break;
        start = comma + 1;
    }
    return out;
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

    emitProgress(L"正在建立已安装软件指纹索引", L"枚举卸载列表、服务、UWP 与开始菜单...", 0.02, 0);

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
        emitProgress(std::wstring(L"正在搜索: ") + GetCategoryMeta(catId).title, L"准备扫描...", ev.progress01, ctx.runningBytes);

        size_t beforeRules = report.rules.size();
        fn(ctx, report.rules);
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
        emitProgress(std::wstring(L"已完成: ") + GetCategoryMeta(catId).title,
                     FormatBytes(catBytes) + L" · " + FormatCount(catItems) + L" 项",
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
        cancelFlag.load() ? L"扫描已取消" : L"深度扫描完成",
        L"共发现 " + FormatCount(report.TotalDiscoveredItems()) + L" 项",
        1.0,
        report.TotalDiscoveredBytes());
    return report;
}

CleanReport Engine::Clean(
    ScanReport& report,
    const CleanOptions& options,
    std::atomic<bool>& cancelFlag,
    ProgressCallback onProgress,
    DetailedProgressCallback onDetailedProgress) {
    auto t0 = std::chrono::steady_clock::now();
    CleanReport out;

    size_t totalToProcess = report.TotalSelectedItems();
    if (totalToProcess == 0) {
        out.notes.push_back(L"没有选中的清理项目");
        return out;
    }

    if (options.dryRun) {
        for (const auto& rule : report.rules) {
            if (rule.lockedByPrivilege) continue;
            for (const auto& item : rule.items) {
                if (!item.selected) continue;
                out.bytesFreed += item.sizeBytes;
                ++out.itemsCleaned;
            }
        }
        out.notes.push_back(L"演练模式 (Dry-Run)：未执行任何实际删除操作");
        auto t1 = std::chrono::steady_clock::now();
        out.durationSeconds = std::chrono::duration<double>(t1 - t0).count();
        return out;
    }

    ProgressEvent ev;
    ev.totalCount = totalToProcess;
    ULONGLONG lastEmitMs = 0;
    auto emitClean = [&](const std::wstring& phase, const std::wstring& target, double p01, size_t doneCount, uint64_t liveBytes, bool force) {
        ULONGLONG nowMs = GetTickCount64();
        if (!force && (nowMs - lastEmitMs) < 40) return;
        lastEmitMs = nowMs;
        ev.phase = phase;
        ev.currentTarget = target;
        ev.progress01 = p01;
        ev.processedCount = doneCount;
        ev.totalCount = totalToProcess;
        ev.liveBytes = liveBytes;
        if (onProgress) onProgress(phase, target, p01, liveBytes);
        if (onDetailedProgress) onDetailedProgress(ev);
    };

    // Step 1: Collect & back up registry targets before modifying registry
    std::vector<CleanItem> regTargets;
    for (const auto& rule : report.rules) {
        if (rule.lockedByPrivilege) continue;
        for (const auto& item : rule.items) {
            if (item.selected &&
                (item.actionKind == ItemActionKind::DeleteRegistryKey ||
                 item.actionKind == ItemActionKind::DeleteRegistryValue)) {
                regTargets.push_back(item);
            }
        }
    }

    bool allowRegDelete = true;
    if (!regTargets.empty() && options.backupRegistry) {
        std::wstring backupDir = options.backupDirectory.empty() ? DefaultBackupDirectory() : options.backupDirectory;
        std::wstring backupErr;
        emitClean(L"正在备份注册表项", backupDir, 0.03, 0, 0, true);
        if (!scanners::ExportRegistryBackup(regTargets, backupDir, out.registryBackupFile, backupErr)) {
            allowRegDelete = false;
            ++out.errorsCount;
            out.notes.push_back(L"注册表备份失败，已安全跳过所有注册表清理项: " + backupErr);
        } else {
            out.notes.push_back(L"已自动导出注册表备份: " + out.registryBackupFile);
        }
    }

    size_t processed = 0;
    double currentPct = 0.0;

    // Step 2: Execute deletions
    // For Recycle Bin mode, batch short RemoveFile/DeleteDirectoryTree paths
    std::vector<std::wstring> recycleBatch;
    std::vector<CleanItem*> recycleBatchItems;
    uint64_t recycleBatchBytes = 0;
    auto flushRecycleBatch = [&]() {
        if (recycleBatch.empty()) return;
        emitClean(
            L"正在移至回收站",
            L"批量移入 " + FormatCount(recycleBatch.size()) + L" 项 (" + FormatBytes(recycleBatchBytes) + L")...",
            currentPct, processed, out.bytesFreed, true);
        if (DeleteBatchToRecycleBin(recycleBatch, recycleBatchBytes, out)) {
            for (auto* ptr : recycleBatchItems) {
                if (ptr) ptr->cleaned = true;
            }
        } else {
            out.itemsSkippedLocked += recycleBatch.size();
            out.notes.push_back(L"部分项目无法移至回收站（可能正被占用或路径受限），已跳过");
        }
        recycleBatch.clear();
        recycleBatchItems.clear();
        recycleBatchBytes = 0;
    };

    for (auto& rule : report.rules) {
        if (cancelFlag.load(std::memory_order_relaxed)) break;
        if (rule.lockedByPrivilege) continue;

        bool ruleFirstItem = true;
        for (auto& item : rule.items) {
            if (cancelFlag.load(std::memory_order_relaxed)) break;
            if (!item.selected) continue;

            ++processed;
            currentPct = static_cast<double>(processed) / static_cast<double>(totalToProcess);
            bool isBlockingAction = (item.actionKind == ItemActionKind::RunSystemCommand ||
                                     item.actionKind == ItemActionKind::DeleteDirectoryTree ||
                                     item.actionKind == ItemActionKind::ClearDirectoryContents ||
                                     item.actionKind == ItemActionKind::EmptyRecycleBin);
            bool forceEmit = (processed == 1 || processed == totalToProcess || ruleFirstItem || isBlockingAction);
            ruleFirstItem = false;
            emitClean(L"正在清理: " + rule.name, item.path, currentPct, processed, out.bytesFreed, forceEmit);

            switch (item.actionKind) {
                case ItemActionKind::RemoveFile: {
                    if (options.useRecycleBin && item.path.size() < MAX_PATH - 4) {
                        recycleBatch.push_back(item.path);
                        recycleBatchItems.push_back(&item);
                        recycleBatchBytes += item.sizeBytes;
                        item.selected = false;
                        if (recycleBatch.size() >= 64) flushRecycleBatch();
                    } else {
                        DeleteStats st;
                        if (DeleteSingleFileFast(item.path, st)) {
                            out.bytesFreed += st.bytesDeleted > 0 ? st.bytesDeleted : item.sizeBytes;
                            ++out.itemsCleaned;
                            item.cleaned = true;
                        } else {
                            out.itemsSkippedLocked += st.skippedLocked;
                            out.errorsCount += st.errors;
                            if (!PathExistsRaw(item.path)) item.cleaned = true;
                        }
                        item.selected = false;
                    }
                    break;
                }
                case ItemActionKind::DeleteDirectoryTree: {
                    if (options.useRecycleBin && item.path.size() < MAX_PATH - 4) {
                        recycleBatch.push_back(item.path);
                        recycleBatchItems.push_back(&item);
                        recycleBatchBytes += item.sizeBytes;
                        item.selected = false;
                        if (recycleBatch.size() >= 32) flushRecycleBatch();
                    } else {
                        DeleteStats st;
                        uint64_t liveCounter = out.bytesFreed;
                        DeleteDirectoryContentsFast(
                            item.path, cancelFlag, st, true,
                            [&](const std::wstring& curPath, uint64_t deltaBytes) {
                                liveCounter += deltaBytes;
                                emitClean(L"正在清理: " + rule.name, curPath, currentPct, processed, liveCounter, false);
                            });
                        out.bytesFreed += st.bytesDeleted;
                        out.itemsSkippedLocked += st.skippedLocked;
                        out.errorsCount += st.errors;
                        if (st.filesDeleted > 0 || !PathExistsRaw(item.path)) {
                            ++out.itemsCleaned;
                            item.cleaned = true;
                        }
                        item.selected = false;
                    }
                    break;
                }
                case ItemActionKind::ClearDirectoryContents: {
                    DeleteStats st;
                    uint64_t liveCounter = out.bytesFreed;
                    DeleteDirectoryContentsFast(
                        item.path, cancelFlag, st, false,
                        [&](const std::wstring& curPath, uint64_t deltaBytes) {
                            liveCounter += deltaBytes;
                            emitClean(L"正在清理: " + rule.name, curPath, currentPct, processed, liveCounter, false);
                        });
                    out.bytesFreed += st.bytesDeleted;
                    out.itemsSkippedLocked += st.skippedLocked;
                    out.errorsCount += st.errors;
                    if (st.filesDeleted > 0 || st.skippedLocked == 0) {
                        ++out.itemsCleaned;
                        item.cleaned = true;
                    }
                    item.selected = false;
                    break;
                }
                case ItemActionKind::EmptyRecycleBin: {
                    flushRecycleBatch();
                    HRESULT hr = SHEmptyRecycleBinW(nullptr, nullptr, SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND);
                    if (SUCCEEDED(hr) || hr == S_FALSE || hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)) {
                        out.bytesFreed += item.sizeBytes;
                        ++out.itemsCleaned;
                        item.cleaned = true;
                    } else {
                        ++out.errorsCount;
                        out.notes.push_back(L"清空回收站返回非零状态");
                    }
                    item.selected = false;
                    break;
                }
                case ItemActionKind::DeleteRegistryKey: {
                    if (!allowRegDelete) continue;
                    HKEY root = nullptr;
                    std::wstring subKey;
                    if (ParseRegistryPath(item.path, root, subKey)) {
                        LSTATUS st = RegDeleteTreeW(root, subKey.c_str());
                        if (st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND) {
                            ++out.itemsCleaned;
                            item.cleaned = true;
                        } else if (st == ERROR_ACCESS_DENIED) {
                            ++out.itemsSkippedLocked;
                        } else {
                            ++out.errorsCount;
                        }
                    }
                    item.selected = false;
                    break;
                }
                case ItemActionKind::DeleteRegistryValue: {
                    if (!allowRegDelete) continue;
                    HKEY root = nullptr;
                    std::wstring subKey;
                    if (ParseRegistryPath(item.path, root, subKey)) {
                        HKeyGuard hKey;
                        LSTATUS st = RegOpenKeyExW(root, subKey.c_str(), 0, KEY_SET_VALUE, &hKey);
                        if (st == ERROR_SUCCESS) {
                            st = RegDeleteValueW(hKey, item.valueName.c_str());
                            if (st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND) {
                                ++out.itemsCleaned;
                                item.cleaned = true;
                            } else if (st == ERROR_ACCESS_DENIED) {
                                ++out.itemsSkippedLocked;
                            } else {
                                ++out.errorsCount;
                            }
                        } else if (st == ERROR_FILE_NOT_FOUND) {
                            ++out.itemsCleaned;
                            item.cleaned = true;
                        } else {
                            ++out.itemsSkippedLocked;
                        }
                    }
                    item.selected = false;
                    break;
                }
                case ItemActionKind::RunSystemCommand: {
                    flushRecycleBatch();
                    emitClean(
                        L"正在执行系统命令: " + rule.name,
                        item.path + L"（系统后台处理中，请稍候...）",
                        currentPct, processed, out.bytesFreed, true);
                    DWORD exitCode = 0;
                    if (RunHiddenCommand(item.path, cancelFlag, exitCode, [&](uint64_t elapsedSec) {
                            emitClean(
                                L"正在执行系统命令: " + rule.name,
                                item.path + L"（已运行 " + FormatElapsedZh(elapsedSec) + L"，系统后台处理中...）",
                                currentPct, processed, out.bytesFreed, true);
                        }) && exitCode == 0) {
                        out.bytesFreed += item.sizeBytes;
                        ++out.itemsCleaned;
                        item.cleaned = true;
                        out.notes.push_back(L"系统命令执行成功: " + item.path);
                    } else {
                        ++out.errorsCount;
                        out.notes.push_back(L"系统命令未完成或返回错误: " + item.path);
                    }
                    item.selected = false;
                    break;
                }
            }
        }
        flushRecycleBatch();
    }

    flushRecycleBatch();

    auto t1 = std::chrono::steady_clock::now();
    out.durationSeconds = std::chrono::duration<double>(t1 - t0).count();

    emitClean(
        cancelFlag.load() ? L"清理已取消" : L"清理完成",
        L"已释放 " + FormatBytes(out.bytesFreed) + L" · 成功 " + FormatCount(out.itemsCleaned) + L" 项",
        1.0,
        processed,
        out.bytesFreed,
        true);
    return out;
}

std::string Engine::ToJson(const ScanReport& report) {
    std::ostringstream oss;
    oss << "{\n";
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
    oss << "  \"itemsCleaned\": " << report.itemsCleaned << ",\n";
    oss << "  \"itemsSkippedLocked\": " << report.itemsSkippedLocked << ",\n";
    oss << "  \"errorsCount\": " << report.errorsCount << ",\n";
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

char* sysclean_scan_json(const char* categoryFilterCsv) {
    sysclean::Engine engine;
    std::atomic<bool> cancel{false};
    auto filter = sysclean::ParseCategoryCsv(categoryFilterCsv);
    auto report = engine.Scan(cancel, nullptr, filter);
    return sysclean::DuplicateUtf8CString(sysclean::Engine::ToJson(report));
}

char* sysclean_clean_json(const char* categoryFilterCsv, int flags) {
    const bool includeModerate = (flags & 1) != 0;
    const bool useRecycleBin = (flags & 2) != 0;
    const bool dryRun = (flags & 4) != 0;

    sysclean::Engine engine;
    std::atomic<bool> cancel{false};
    auto filter = sysclean::ParseCategoryCsv(categoryFilterCsv);
    auto report = engine.Scan(cancel, nullptr, filter);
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

void sysclean_free_string(char* ptr) {
    std::free(ptr);
}

} // extern "C"
