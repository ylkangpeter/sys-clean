#include "ui/i18n.hpp"
#include "engine/protected_cleanup.hpp"
#include "engine/history.hpp"
#include "sysclean/engine.hpp"
#include "engine/scanners.hpp"
#include "engine/win_utils.hpp"
#include <windows.h>
#include <algorithm>
#include <chrono>
namespace sysclean {
using namespace util;
namespace {
std::wstring FormatElapsedZh(uint64_t seconds) {
    if (seconds < 60) {
        return std::to_wstring(seconds) + sysclean::i18n::Text(L" 秒");
    }
    return std::to_wstring(seconds / 60) + sysclean::i18n::Text(L" 分 ") + std::to_wstring(seconds % 60) + sysclean::i18n::Text(L" 秒");
}

enum class SystemCommandKind {
    Unknown = 0,
    Dism,
    PowerCfgHiberOff,
    PingTest
};

bool ResolveAllowedSystemCommand(
    const std::wstring& cmdLine,
    std::wstring& outExePath,
    std::wstring& outFullCmdLine,
    SystemCommandKind* outKind = nullptr,
    bool* outIsSystemMaintenance = nullptr) {
    outExePath.clear();
    outFullCmdLine.clear();
    if (outKind) *outKind = SystemCommandKind::Unknown;
    if (outIsSystemMaintenance) *outIsSystemMaintenance = false;
    std::wstring trimmed = util::Trim(cmdLine);
    if (trimmed.empty()) return false;

    std::wstring exeToken;
    std::wstring args;
    if (trimmed.front() == L'"') {
        size_t closeQ = trimmed.find(L'"', 1);
        if (closeQ == std::wstring::npos) return false;
        exeToken = trimmed.substr(1, closeQ - 1);
        args = util::Trim(trimmed.substr(closeQ + 1));
    } else {
        size_t sp = trimmed.find_first_of(L" \t");
        if (sp == std::wstring::npos) {
            exeToken = trimmed;
        } else {
            exeToken = trimmed.substr(0, sp);
            args = util::Trim(trimmed.substr(sp + 1));
        }
    }

    std::wstring leaf = util::ToLower(util::GetFileName(exeToken));
    const wchar_t* allowedExe = nullptr;
    SystemCommandKind kind = SystemCommandKind::Unknown;
    bool isMaintenance = false;
    if (leaf == L"dism.exe" && util::EqualsI(args, L"/Online /Cleanup-Image /StartComponentCleanup")) {
        allowedExe = L"dism.exe";
        kind = SystemCommandKind::Dism;
        isMaintenance = true;
    } else if (leaf == L"powercfg.exe" && util::EqualsI(args, L"/h off")) {
        allowedExe = L"powercfg.exe";
        kind = SystemCommandKind::PowerCfgHiberOff;
        isMaintenance = true;
    } else if (leaf == L"ping.exe" && util::StartsWithI(args, L"-n ") &&
               args.find(L"127.0.0.1") != std::wstring::npos &&
               args.find_first_of(L"&|;><^`$") == std::wstring::npos) {
        allowedExe = L"ping.exe";
        kind = SystemCommandKind::PingTest;
        isMaintenance = false;
    } else {
        return false;
    }

    outExePath = util::ResolveSystemBinaryPath(allowedExe);
    if (outExePath.empty()) return false;
    outFullCmdLine = L"\"" + outExePath + L"\"" + (args.empty() ? L"" : (L" " + args));
    if (outKind) *outKind = kind;
    if (outIsSystemMaintenance) *outIsSystemMaintenance = isMaintenance;
    return true;
}

bool RunHiddenCommand(
    const std::wstring& cmdLine,
    const std::atomic<bool>& cancelFlag,
    DWORD& outExitCode,
    const std::function<void(uint64_t elapsedSeconds, bool cancelPending)>& onTick = nullptr,
    SystemCommandKind* outKind = nullptr) {
    outExitCode = static_cast<DWORD>(-1);
    std::wstring exePath;
    std::wstring mutableCmd;
    SystemCommandKind kind = SystemCommandKind::Unknown;
    bool isSystemMaintenance = false;
    if (!ResolveAllowedSystemCommand(cmdLine, exePath, mutableCmd, &kind, &isSystemMaintenance)) {
        return false;
    }
    if (outKind) *outKind = kind;
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi = {};

    if (!CreateProcessW(exePath.c_str(), mutableCmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        return false;
    }

    ULONGLONG startMs = GetTickCount64();
    uint64_t lastReportedSec = 0;
    bool cancelPending = false;

    while (true) {
        DWORD wait = WaitForSingleObject(pi.hProcess, 100);
        if (wait == WAIT_OBJECT_0) {
            GetExitCodeProcess(pi.hProcess, &outExitCode);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return true;
        }
        bool cancelNow = cancelFlag.load(std::memory_order_relaxed);
        if (cancelNow && !isSystemMaintenance) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 1000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return false;
        }
        uint64_t elapsedSec = (GetTickCount64() - startMs) / 1000ULL;
        if (cancelNow && !cancelPending) {
            cancelPending = true;
            lastReportedSec = elapsedSec;
            if (onTick) onTick(elapsedSec, true);
        } else if (onTick && elapsedSec > lastReportedSec) {
            lastReportedSec = elapsedSec;
            onTick(elapsedSec, cancelPending);
        }
    }
}

} // namespace

CleanReport Engine::Clean(
    ScanReport& report,
    const CleanOptions& options,
    std::atomic<bool>& cancelFlag,
    ProgressCallback onProgress,
    DetailedProgressCallback onDetailedProgress) {
    auto t0 = std::chrono::steady_clock::now();
    CleanReport out;

    ProtectionPolicy policy;
    std::wstring policyError;
    if(!policy.Load(policyError)){
        ++out.errorsCount;
        out.notes.push_back(sysclean::i18n::Text(L"无法读取白名单，已停止清理：")+policyError);
        return out;
    }
    ScanReport preview;
    if(options.dryRun)preview=report;
    auto& targets=options.dryRun?preview:report;
    const size_t scanProtected = targets.itemsSkippedProtected;
    out.itemsSkippedProtected = scanProtected;
    for(auto& r:targets.rules)FilterProtected(r,policy,out.itemsSkippedProtected,cancelFlag,true);
    out.itemsSkippedProtectedAtClean = out.itemsSkippedProtected - scanProtected;
    if(out.itemsSkippedProtectedAtClean > 0)
        out.notes.push_back(sysclean::i18n::Text(L"清理阶段白名单保护或安全校验跳过 ") + FormatCount(out.itemsSkippedProtectedAtClean) + sysclean::i18n::Text(L" 项"));
    else if(out.itemsSkippedProtected)
        out.notes.push_back(sysclean::i18n::Text(L"白名单保护或无法安全处理，已跳过 ")+FormatCount(out.itemsSkippedProtected)+sysclean::i18n::Text(L" 项"));
    if(cancelFlag.load()){out.cancelled=true;return out;}
    size_t totalToProcess = targets.TotalSelectedItems();
    if (totalToProcess == 0) {
        if (out.itemsSkippedProtectedAtClean == 0) {
            out.notes.push_back(sysclean::i18n::Text(L"没有选中的清理项目"));
        }
        return out;
    }

    if (options.dryRun) {
        bool notedBinReject = false;
        for (const auto& rule : targets.rules) {
            if (cancelFlag.load(std::memory_order_relaxed)) {
                out.cancelled = true;
                break;
            }
            if (rule.lockedByPrivilege) continue;
            for (const auto& item : rule.items) {
                if (cancelFlag.load(std::memory_order_relaxed)) {
                    out.cancelled = true;
                    break;
                }
                if (!item.selected) continue;
                const bool fileAction = item.actionKind == ItemActionKind::RemoveFile ||
                    item.actionKind == ItemActionKind::DeleteDirectoryTree ||
                    item.actionKind == ItemActionKind::ClearDirectoryContents;
                if (fileAction && options.useRecycleBin) {
                    std::wstring shellPath;
                    RecycleItemStatus reason{};
                    if (!IsPathSupportedForRecycleBin(item.path,shellPath,reason,false)) {
                        ++out.itemsSkippedUnsupported;
                        continue;
                    }
                }
                if (!VerifyCleanItemIdentity(item,&cancelFlag)) {
                    if (cancelFlag.load()) { out.cancelled = true; break; }
                    ++out.itemsSkippedChanged;
                    continue;
                }
                if (options.useRecycleBin) {
                    switch (item.actionKind) {
                        case ItemActionKind::RemoveFile:
                        case ItemActionKind::DeleteDirectoryTree:
                            out.bytesRecycled += item.sizeBytes;
                            ++out.itemsRecycled;
                            break;
                        case ItemActionKind::ClearDirectoryContents: {
                            out.itemsSkippedUnsupported += item.excludedChildren;
                            for (const auto& child : *item.children) {
                                if (cancelFlag.load()) { out.cancelled = true; break; }
                                std::wstring shellPath;
                                RecycleItemStatus reason{};
                                if (IsPathSupportedForRecycleBin(child.path,shellPath,reason,false)) {
                                    out.bytesRecycled += child.sizeBytes;
                                    ++out.itemsRecycled;
                                } else ++out.itemsSkippedUnsupported;
                            }
                            break;
                        }
                        case ItemActionKind::EmptyRecycleBin:
                            ++out.itemsSkippedUnsupported;
                            if (!notedBinReject) {
                                notedBinReject = true;
                                out.notes.push_back(sysclean::i18n::Text(L"回收站模式下已拒绝清空回收站操作"));
                            }
                            break;
                        case ItemActionKind::DeleteRegistryKey:
                        case ItemActionKind::DeleteRegistryValue:
                            ++out.itemsCleaned;
                            break;
                        case ItemActionKind::RunSystemCommand: {
                            std::wstring dummyExe, dummyCmd;
                            SystemCommandKind cmdKind = SystemCommandKind::Unknown;
                            ResolveAllowedSystemCommand(item.path, dummyExe, dummyCmd, &cmdKind);
                            if (cmdKind == SystemCommandKind::Dism) {
                                out.bytesEstimatedFreed += item.sizeBytes;
                            } else {
                                out.bytesFreed += item.sizeBytes;
                            }
                            ++out.itemsCleaned;
                            break;
                        }
                    }
                } else {
                    if (item.actionKind == ItemActionKind::RunSystemCommand) {
                        std::wstring dummyExe, dummyCmd;
                        SystemCommandKind cmdKind = SystemCommandKind::Unknown;
                        ResolveAllowedSystemCommand(item.path, dummyExe, dummyCmd, &cmdKind);
                        if (cmdKind == SystemCommandKind::Dism) {
                            out.bytesEstimatedFreed += item.sizeBytes;
                        } else {
                            out.bytesFreed += item.sizeBytes;
                        }
                    } else {
                        out.bytesFreed += item.sizeBytes;
                    }
                    ++out.itemsCleaned;
                }
            }
        }
        out.notes.push_back(sysclean::i18n::Text(L"演练模式 (Dry-Run)：未执行任何实际删除操作"));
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
        emitClean(sysclean::i18n::Text(L"正在备份注册表项"), backupDir, 0.03, 0, 0, true);
        if (!scanners::ExportRegistryBackup(regTargets, backupDir, out.registryBackupFile, backupErr)) {
            allowRegDelete = false;
            ++out.errorsCount;
            out.notes.push_back(sysclean::i18n::Text(L"注册表备份失败，已安全跳过所有注册表清理项: ") + backupErr);
        } else {
            out.notes.push_back(sysclean::i18n::Text(L"已自动导出注册表备份: ") + out.registryBackupFile);
        }
    }

    size_t processed = 0;
    double currentPct = 0.0;

    // Step 2: Execute deletions
    // For Recycle Bin mode, batch RemoveFile/DeleteDirectoryTree paths via shared IFileOperation helper
    std::vector<RecycleRequest> recycleBatch;
    std::vector<CleanItem*> recycleBatchItems;
    uint64_t recycleBatchBytes = 0;
    bool notedRecycleSkipped = false;
    bool notedRecycleUnsupported = false;
    bool notedRecycleError = false;
    bool notedBinRejected = false;
    bool operationCancelled = false;
    auto verifyOrSkipItem = [&](CleanItem& item) -> bool {
        if (options.useRecycleBin) {
            std::wstring shellPath;
            RecycleItemStatus reason{};
            if (!IsPathSupportedForRecycleBin(item.path,shellPath,reason,false)) {
                ++out.itemsSkippedUnsupported;
                item.selected = false;
                return false;
            }
        }
        if (VerifyCleanItemIdentity(item, &cancelFlag)) return true;
        if (cancelFlag.load()) return false;
        if (!PathExistsRaw(item.path)) ++out.errorsCount;
        else ++out.itemsSkippedChanged;
        item.cleaned = false;
        item.selected = false;
        return false;
    };
    auto isCancelled = [&]() {
        return operationCancelled || cancelFlag.load(std::memory_order_relaxed);
    };
    // Permanent cleanup walks the original manifest. Never enumerate a new
    // child for deletion, even if another writer is active during cleanup.
    auto deleteSnapshot = [&](auto&& self, const CleanItem& entry, DeleteStats& st,
                              const auto& progress) -> void {
        if (isCancelled()) return;
        if (entry.actionKind == ItemActionKind::RemoveFile) {
            const auto before = st.bytesDeleted;
            if (DeleteScannedEntry(entry,st,out.itemsSkippedChanged)) progress(entry.path,st.bytesDeleted-before);
            return;
        }
        if (!entry.children) { ++out.itemsSkippedChanged; return; }
        out.itemsSkippedUnsupported += entry.excludedChildren;
        for (const auto& child : *entry.children) {
            if (isCancelled()) return;
            self(self,child,st,progress);
        }
        if (entry.actionKind == ItemActionKind::DeleteDirectoryTree && !isCancelled()) {
            DeleteScannedEntry(entry,st,out.itemsSkippedChanged);
        }
    };
    auto flushRecycleBatch = [&]() {
        if (recycleBatch.empty()) return;
        emitClean(
            sysclean::i18n::Text(L"正在移至回收站"),
            sysclean::i18n::Text(L"批量移入 ") + FormatCount(recycleBatch.size()) + sysclean::i18n::Text(L" 项 (") + FormatBytes(recycleBatchBytes) + L")...",
            currentPct, processed, out.bytesFreed + out.bytesRecycled, true);

        uint64_t liveBatchRecycled = 0;
        RecycleBatchResult batchRes = RecycleItems(
            recycleBatch,
            cancelFlag,
            nullptr,
            [&](const std::wstring& curPath, uint64_t deltaBytes) {
                liveBatchRecycled += deltaBytes;
                emitClean(sysclean::i18n::Text(L"正在移至回收站"), curPath, currentPct, processed,
                          out.bytesFreed + out.bytesRecycled + liveBatchRecycled, false);
            });

        if (batchRes.cancelled || cancelFlag.load(std::memory_order_relaxed)) {
            operationCancelled = true;
        }

        for (size_t i = 0; i < recycleBatchItems.size() && i < batchRes.items.size(); ++i) {
            CleanItem* ptr = recycleBatchItems[i];
            const auto& r = batchRes.items[i];
            switch (r.status) {
                case RecycleItemStatus::Recycled:
                    if (ptr) {
                        ptr->cleaned = true;
                        ptr->selected = false;
                    }
                    out.bytesRecycled += r.bytesRecycled;
                    ++out.itemsRecycled;
                    break;
                case RecycleItemStatus::SkippedChanged:
                    if (ptr) ptr->selected = false;
                    ++out.itemsSkippedChanged;
                    break;
                case RecycleItemStatus::SkippedUnsupported:
                    if (ptr) ptr->selected = false;
                    ++out.itemsSkippedUnsupported;
                    if (!notedRecycleUnsupported) {
                        notedRecycleUnsupported = true;
                        out.notes.push_back(sysclean::i18n::Text(L"部分项目路径不支持回收站（超长路径/网络路径/重解析点），已安全跳过且未永久删除"));
                    }
                    break;
                case RecycleItemStatus::SkippedLocked:
                    if (ptr) ptr->selected = false;
                    ++out.itemsSkippedLocked;
                    if (!notedRecycleSkipped) {
                        notedRecycleSkipped = true;
                        out.notes.push_back(sysclean::i18n::Text(L"部分项目正被占用或权限受限，无法移至回收站，已跳过"));
                    }
                    break;
                case RecycleItemStatus::Cancelled:
                    operationCancelled = true;
                    if (ptr) {
                        ptr->cleaned = false;
                        ptr->selected = true;
                    }
                    break;
                case RecycleItemStatus::Failed:
                    if (ptr) ptr->selected = false;
                    ++out.errorsCount;
                    if (!notedRecycleError) {
                        notedRecycleError = true;
                        out.notes.push_back(sysclean::i18n::Text(L"部分项目移至回收站失败，已保留原位并记录错误"));
                    }
                    break;
            }
        }
        recycleBatch.clear();
        recycleBatchItems.clear();
        recycleBatchBytes = 0;
    };

    for (auto& rule : report.rules) {
        if (isCancelled()) break;
        if (rule.lockedByPrivilege) continue;

        bool ruleFirstItem = true;
        for (auto& item : rule.items) {
            if (isCancelled()) break;
            if (!item.selected) continue;

            ++processed;
            currentPct = static_cast<double>(processed) / static_cast<double>(totalToProcess);
            bool isBlockingAction = (item.actionKind == ItemActionKind::RunSystemCommand ||
                                     item.actionKind == ItemActionKind::DeleteDirectoryTree ||
                                     item.actionKind == ItemActionKind::ClearDirectoryContents ||
                                     item.actionKind == ItemActionKind::EmptyRecycleBin);
            bool forceEmit = (processed == 1 || processed == totalToProcess || ruleFirstItem || isBlockingAction);
            ruleFirstItem = false;
            emitClean(sysclean::i18n::Text(L"正在清理: ") + rule.name, item.path, currentPct, processed, out.bytesFreed + out.bytesRecycled, forceEmit);

            switch (item.actionKind) {
                case ItemActionKind::RemoveFile: {
                    if (!verifyOrSkipItem(item)) break;
                    if (options.useRecycleBin) {
                        recycleBatch.push_back({item.path, item.sizeBytes, &item});
                        recycleBatchItems.push_back(&item);
                        recycleBatchBytes += item.sizeBytes;
                        if (recycleBatch.size() >= 64) {
                            flushRecycleBatch();
                            if (isCancelled()) break;
                        }
                    } else {
                        DeleteStats st;
                        if (DeleteScannedEntry(item,st,out.itemsSkippedChanged)) {
                            out.bytesFreed += st.bytesDeleted > 0 ? st.bytesDeleted : item.sizeBytes;
                            ++out.itemsCleaned;
                            item.cleaned = true;
                        } else {
                            out.itemsSkippedLocked += st.skippedLocked;
                            out.errorsCount += st.errors;
                        }
                        item.selected = false;
                    }
                    break;
                }
                case ItemActionKind::DeleteDirectoryTree: {
                    if (!verifyOrSkipItem(item)) break;
                    if (options.useRecycleBin) {
                        recycleBatch.push_back({item.path, item.sizeBytes, &item});
                        recycleBatchItems.push_back(&item);
                        recycleBatchBytes += item.sizeBytes;
                        if (recycleBatch.size() >= 32) {
                            flushRecycleBatch();
                            if (isCancelled()) break;
                        }
                    } else {
                        DeleteStats st;
                        uint64_t liveCounter = out.bytesFreed + out.bytesRecycled;
                        const auto skippedBefore = out.itemsSkippedChanged + out.itemsSkippedUnsupported;
                        deleteSnapshot(deleteSnapshot, item, st,
                            [&](const std::wstring& curPath, uint64_t deltaBytes) {
                                liveCounter += deltaBytes;
                                emitClean(sysclean::i18n::Text(L"正在清理: ") + rule.name, curPath, currentPct, processed, liveCounter, false);
                            });
                        out.bytesFreed += st.bytesDeleted;
                        out.itemsSkippedLocked += st.skippedLocked;
                        out.errorsCount += st.errors;
                        if (cancelFlag.load(std::memory_order_relaxed)) {
                            operationCancelled = true;
                            item.cleaned = false;
                        } else {
                            if (st.skippedLocked == 0 && st.errors == 0 && !PathExistsRaw(item.path) &&
                                skippedBefore == out.itemsSkippedChanged + out.itemsSkippedUnsupported) {
                                ++out.itemsCleaned;
                                item.cleaned = true;
                            }
                            item.selected = false;
                        }
                    }
                    break;
                }
                case ItemActionKind::ClearDirectoryContents: {
                    if (options.useRecycleBin) flushRecycleBatch();
                    if (isCancelled() || !verifyOrSkipItem(item)) break;
                    if (options.useRecycleBin) {
                        uint64_t liveCounter = out.bytesFreed + out.bytesRecycled;
                        std::vector<RecycleRequest> requests;
                        for (const auto& child : *item.children)
                            requests.push_back({child.path, child.sizeBytes, &child});
                        RecycleBatchResult dirRes = RecycleItems(
                            requests,
                            cancelFlag,
                            nullptr,
                            [&](const std::wstring& curPath, uint64_t deltaBytes) {
                                liveCounter += deltaBytes;
                                emitClean(sysclean::i18n::Text(L"正在移至回收站: ") + rule.name, curPath, currentPct, processed, liveCounter, false);
                            });
                        dirRes.itemsSkippedUnsupported += item.excludedChildren;
                        out.itemsSkippedChanged += dirRes.itemsSkippedChanged;
                        out.bytesRecycled += dirRes.bytesRecycled;
                        out.itemsRecycled += dirRes.itemsRecycled;
                        out.itemsSkippedLocked += dirRes.itemsSkippedLocked;
                        out.itemsSkippedUnsupported += dirRes.itemsSkippedUnsupported;
                        out.errorsCount += dirRes.errorsCount;
                        if (dirRes.itemsSkippedUnsupported > 0 && !notedRecycleUnsupported) {
                            notedRecycleUnsupported = true;
                            out.notes.push_back(sysclean::i18n::Text(L"部分目录子项路径不支持回收站（超长路径/网络路径/重解析点），已安全跳过且未永久删除"));
                        }
                        if (dirRes.itemsSkippedLocked > 0 && !notedRecycleSkipped) {
                            notedRecycleSkipped = true;
                            out.notes.push_back(sysclean::i18n::Text(L"部分目录子项正被占用或权限受限，无法移至回收站，已跳过"));
                        }
                        if (dirRes.errorsCount > 0 && !notedRecycleError) {
                            notedRecycleError = true;
                            out.notes.push_back(sysclean::i18n::Text(L"部分目录子项移至回收站失败，已保留原位并记录错误"));
                        }
                        if (dirRes.cancelled || cancelFlag.load(std::memory_order_relaxed)) {
                            operationCancelled = true;
                            item.cleaned = false;
                            item.selected = true;
                        } else {
                            if (dirRes.itemsSkippedChanged == 0 && dirRes.itemsSkippedLocked == 0 &&
                                dirRes.itemsSkippedUnsupported == 0 &&
                                dirRes.errorsCount == 0) {
                                item.cleaned = true;
                            }
                            item.selected = false;
                        }
                    } else {
                        DeleteStats st;
                        uint64_t liveCounter = out.bytesFreed + out.bytesRecycled;
                        const auto skippedBefore = out.itemsSkippedChanged + out.itemsSkippedUnsupported;
                        deleteSnapshot(deleteSnapshot, item, st,
                            [&](const std::wstring& curPath, uint64_t deltaBytes) {
                                liveCounter += deltaBytes;
                                emitClean(sysclean::i18n::Text(L"正在清理: ") + rule.name, curPath, currentPct, processed, liveCounter, false);
                            });
                        out.bytesFreed += st.bytesDeleted;
                        out.itemsSkippedLocked += st.skippedLocked;
                        out.errorsCount += st.errors;
                        if (cancelFlag.load(std::memory_order_relaxed)) {
                            operationCancelled = true;
                            item.cleaned = false;
                        } else {
                            if (st.skippedLocked == 0 && st.errors == 0 &&
                                skippedBefore == out.itemsSkippedChanged + out.itemsSkippedUnsupported) {
                                ++out.itemsCleaned;
                                item.cleaned = true;
                            }
                            item.selected = false;
                        }
                    }
                    break;
                }
                case ItemActionKind::EmptyRecycleBin: {
                    flushRecycleBatch();
                    if (isCancelled()) break;
                    if (options.useRecycleBin) {
                        ++out.itemsSkippedUnsupported;
                        if (!notedBinRejected) {
                            notedBinRejected = true;
                            out.notes.push_back(sysclean::i18n::Text(L"回收站模式下已拒绝清空回收站操作"));
                        }
                        item.selected = false;
                        break;
                    }
                    uint64_t dummyFreed = 0;
                    std::wstring binErr;
                    if (EmptyRecycleBinSafe(false, dummyFreed, binErr)) {
                        out.bytesFreed += item.sizeBytes > 0 ? item.sizeBytes : dummyFreed;
                        ++out.itemsCleaned;
                        item.cleaned = true;
                    } else {
                        ++out.errorsCount;
                        out.notes.push_back(binErr);
                    }
                    item.selected = false;
                    break;
                }
                case ItemActionKind::DeleteRegistryKey: {
                    if (!allowRegDelete) continue;
                    HKEY root = nullptr;
                    std::wstring subKey;
                    if (!ParseRegistryPath(item.path, root, subKey) || subKey.empty()) {
                        ++out.errorsCount;
                    } else {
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
                    if (!ParseRegistryPath(item.path, root, subKey) || subKey.empty()) {
                        ++out.errorsCount;
                    } else {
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
                    if (isCancelled()) break;
                    emitClean(
                        sysclean::i18n::Text(L"正在执行系统命令: ") + rule.name,
                        item.path + sysclean::i18n::Text(L"（系统后台处理中，请稍候...）"),
                        currentPct, processed, out.bytesFreed + out.bytesRecycled, true);
                    DWORD exitCode = 0;
                    SystemCommandKind cmdKind = SystemCommandKind::Unknown;
                    if (RunHiddenCommand(
                            item.path, cancelFlag, exitCode,
                            [&](uint64_t elapsedSec, bool cancelPending) {
                                std::wstring statusMsg = cancelPending
                                    ? (item.path + sysclean::i18n::Text(L"（已请求取消，等待系统维护命令安全结束... 已运行 ") + FormatElapsedZh(elapsedSec) + sysclean::i18n::Text(L"）"))
                                    : (item.path + sysclean::i18n::Text(L"（已运行 ") + FormatElapsedZh(elapsedSec) + sysclean::i18n::Text(L"，系统后台处理中...）"));
                                emitClean(
                                    sysclean::i18n::Text(L"正在执行系统命令: ") + rule.name,
                                    statusMsg,
                                    currentPct, processed, out.bytesFreed + out.bytesRecycled, true);
                            },
                            &cmdKind) && exitCode == 0) {
                        if (cmdKind == SystemCommandKind::Dism) {
                            out.bytesEstimatedFreed += item.sizeBytes;
                            out.notes.push_back(sysclean::i18n::Text(L"系统命令执行成功: ") + item.path + sysclean::i18n::Text(L" · 预计可释放 ") + FormatBytes(item.sizeBytes));
                        } else if (cmdKind == SystemCommandKind::PowerCfgHiberOff) {
                            std::wstring hiberPath = JoinPath(GetSystemDriveRoot(), L"hiberfil.sys");
                            if (!PathExistsRaw(hiberPath)) {
                                out.bytesFreed += item.sizeBytes;
                            } else {
                                out.bytesEstimatedFreed += item.sizeBytes;
                            }
                            out.notes.push_back(sysclean::i18n::Text(L"系统命令执行成功: ") + item.path);
                        } else {
                            out.bytesFreed += item.sizeBytes;
                            out.notes.push_back(sysclean::i18n::Text(L"系统命令执行成功: ") + item.path);
                        }
                        ++out.itemsCleaned;
                        item.cleaned = true;
                        item.selected = false;
                        if (cancelFlag.load(std::memory_order_relaxed)) {
                            operationCancelled = true;
                        }
                    } else if (cancelFlag.load(std::memory_order_relaxed)) {
                        operationCancelled = true;
                        item.cleaned = false;
                    } else {
                        ++out.errorsCount;
                        out.notes.push_back(sysclean::i18n::Text(L"系统命令未完成或返回错误: ") + item.path);
                        item.selected = false;
                    }
                    break;
                }
            }
        }
        flushRecycleBatch();
        if (isCancelled()) break;
    }

    if (!isCancelled()) {
        flushRecycleBatch();
    }

    if (out.itemsSkippedChanged)
        out.notes.push_back(sysclean::i18n::Text(L"部分项目在扫描后发生变化或被替换，已安全跳过"));
    out.cancelled = isCancelled();
    if (out.cancelled) {
        out.notes.push_back(sysclean::i18n::Text(L"清理已取消，未处理项目已保留"));
    }

    auto t1 = std::chrono::steady_clock::now();
    out.durationSeconds = std::chrono::duration<double>(t1 - t0).count();

    std::wstring finalPhase = out.cancelled
                                  ? L"清理已取消"
                                  : ((out.errorsCount > 0 || out.itemsSkippedLocked > 0 ||
                                      out.itemsSkippedUnsupported > 0 ||
                                      out.itemsSkippedProtectedAtClean > 0 ||
                                      out.itemsSkippedChanged > 0)
                                         ? L"清理部分完成"
                                         : L"清理完成");
    std::wstring finalDetail;
    if (out.bytesRecycled > 0 || out.itemsRecycled > 0) {
        finalDetail = sysclean::i18n::Text(L"已移入回收站 ") + FormatBytes(out.bytesRecycled) + sysclean::i18n::Text(L" · 回收 ") + FormatCount(out.itemsRecycled) + sysclean::i18n::Text(L" 项");
        if (out.bytesFreed > 0 || out.itemsCleaned > 0) {
            finalDetail += sysclean::i18n::Text(L" · 释放 ") + FormatBytes(out.bytesFreed) + L" (" + FormatCount(out.itemsCleaned) + sysclean::i18n::Text(L" 项)");
        }
    } else {
        finalDetail = sysclean::i18n::Text(L"已释放 ") + FormatBytes(out.bytesFreed) + sysclean::i18n::Text(L" · 成功 ") + FormatCount(out.itemsCleaned) + sysclean::i18n::Text(L" 项");
    }
    emitClean(
        sysclean::i18n::Display(finalPhase),
        finalDetail,
        1.0,
        processed,
        out.bytesFreed + out.bytesRecycled,
        true);
    std::wstring summary;
    for(const auto& note:out.notes){
        if(note.find(sysclean::i18n::Text(L"系统命令"))!=std::wstring::npos)continue;
        summary+=note+L" ";
    }
    std::wstring labels;
    for(const auto& rule:report.rules){
        if(std::any_of(rule.items.begin(),rule.items.end(),[](const CleanItem& it){return it.cleaned;})){
            if(!labels.empty())labels+=L"、";
            labels+=rule.name;
        }
    }
    RecordOperation(L"文件与注册表清理",labels,finalPhase,out.itemsCleaned+out.itemsRecycled,
                    out.bytesFreed,out.bytesRecycled,summary,out.registryBackupFile);
    return out;
}

} // namespace sysclean
