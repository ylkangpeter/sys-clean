#include "ui/i18n.hpp"
#include "engine/history.hpp"
#include "engine/policy.hpp"
#include "ui/main_window.hpp"
#include "engine/win_utils.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <unordered_map>

namespace sysclean::ui {

using namespace util;

namespace {
constexpr UINT WM_APP_UNINST_SCAN_DONE = WM_APP + 108;
constexpr UINT WM_APP_UNINST_ACTION_DONE = WM_APP + 109;

struct UninstUiSessionState {
    std::mutex mtx;
    std::wstring lastActionBanner;
    size_t batchAttempted = 0;
    size_t batchSucceeded = 0;
    size_t batchAbortedPreflight = 0;
    size_t batchAbortedBackup = 0;
    size_t batchFailedOther = 0;
    size_t batchBackupSucceeded = 0;
    size_t batchBackupFailed = 0;
    size_t batchGuardedSkipped = 0;
    bool batchCancelled = false;
    std::vector<std::wstring> batchIssues;

    void ResetBatch(size_t guardedSkipped) {
        std::lock_guard<std::mutex> lk(mtx);
        batchAttempted = 0;
        batchSucceeded = 0;
        batchAbortedPreflight = 0;
        batchAbortedBackup = 0;
        batchFailedOther = 0;
        batchBackupSucceeded = 0;
        batchBackupFailed = 0;
        batchGuardedSkipped = guardedSkipped;
        batchCancelled = false;
        batchIssues.clear();
    }
};

UninstUiSessionState g_uninstUi;

void RecomputeFamilyCounts(AppInventoryReport& rep) {
    std::unordered_map<std::wstring, size_t> fams;
    for (const auto& x : rep.apps) ++fams[x.familyKey];
    size_t mv = 0;
    for (const auto& kv : fams) {
        if (kv.second >= 2) ++mv;
    }
    for (auto& x : rep.apps) x.siblingVersionCount = fams[x.familyKey];
    rep.multiVersionAppCount = mv;
}

void CopyTextToClipboard(HWND hwnd, const std::wstring& text) {
    if (text.empty()) return;
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL data = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!data) return;
    if (void* dest = GlobalLock(data)) {
        memcpy(dest, text.c_str(), bytes);
        GlobalUnlock(data);
        if (OpenClipboard(hwnd)) {
            if (EmptyClipboard() && SetClipboardData(CF_UNICODETEXT, data)) data = nullptr;
            CloseClipboard();
        }
    }
    if (data) GlobalFree(data);
}
} // namespace

void MainWindow::EnsureUninstallerInitialized() {
    if (uninstInitialized_) return;
    uninstInitialized_ = true;
    StartUninstallerScan();
}

void MainWindow::StartUninstallerScan() {
    if (uninstScanning_ || uninstBusy_) return;
    if (uninstWorker_.joinable()) uninstWorker_.join();
    uninstCancel_.store(false);
    uninstScanning_ = true;
    uninstStatus_ = sysclean::i18n::Text(L"正在扫描 Win32/MSI、MSIX 商店包、npm CLI 与多版本残留目录...");
    InvalidateRect(hwnd_, nullptr, FALSE);

    uninstWorker_ = std::thread([this]() {
        pendingUninstReport_ = ScanAllInstalledApps(uninstCancel_);
        PostMessageW(hwnd_, WM_APP_UNINST_SCAN_DONE, 0, 0);
    });
}

void MainWindow::StartUninstallerAction(size_t appIndex, bool forceMode) {
    if (uninstScanning_ || uninstBusy_ || appIndex >= uninstReport_.apps.size()) return;
    if (uninstWorker_.joinable()) uninstWorker_.join();

    activeUninstApp_ = uninstReport_.apps[appIndex];
    activeUninstIsBatch_ = false;
    activeUninstWasForce_ = forceMode;
    uninstCancel_.store(false);
    uninstBusy_ = true;
    uninstStatus_ = (forceMode ? sysclean::i18n::Text(L"正在强力删除: ") : sysclean::i18n::Text(L"正在执行官方卸载: ")) + activeUninstApp_.displayName;
    InvalidateRect(hwnd_, nullptr, FALSE);

    InstalledAppInfo appCopy = activeUninstApp_;
    std::wstring backupDir = Engine::DefaultBackupDirectory();
    uninstWorker_ = std::thread([this, appCopy, forceMode, backupDir]() {
        if (forceMode) {
            AppInventoryReport liveInv = ScanAllInstalledApps(uninstCancel_);
            pendingForceRes_ = ForceManualUninstallApp(appCopy, backupDir, liveInv.apps, uninstCancel_);
            auto& r=pendingForceRes_;
            RecordOperation(L"强力卸载",appCopy.displayName,r.succeeded?L"成功":L"未完成",r.filesRemoved,r.bytesReclaimed,0,r.message,r.regBackupFile);
        } else {
            pendingOfficialRes_ = RunOfficialUninstall(appCopy, uninstCancel_);
            auto& r=pendingOfficialRes_;
            RecordOperation(L"官方卸载",appCopy.displayName,r.cancelled?L"取消":
                (r.launched&&!r.timedOut&&!r.stillPresent&&!r.exitCode?L"成功":L"未完成"),1,0,0,r.message);
        }
        PostMessageW(hwnd_, WM_APP_UNINST_ACTION_DONE, 0, 0);
    });
}

void MainWindow::StartUninstallerBatchCleanOld(const std::wstring& familyKey) {
    if (uninstScanning_ || uninstBusy_) return;
    std::vector<InstalledAppInfo> members;
    for (const auto& a : uninstReport_.apps) {
        if (a.familyKey == familyKey) members.push_back(a);
    }
    if (members.size() < 2) return;
    std::stable_sort(members.begin(), members.end(), [](const InstalledAppInfo& a, const InstalledAppInfo& b) {
        int c = CompareVersionStrings(a.displayVersion, b.displayVersion);
        if (c != 0) return c > 0;
        return (a.source == AppSourceKind::OrphanVersion) < (b.source == AppSourceKind::OrphanVersion);
    });

    BatchOldVersionPlan plan = PlanBatchOldVersionCleanup(members, uninstReport_.apps);
    if (plan.cleanableIndices.empty()) {
        std::wstring msg = sysclean::i18n::Text(L"当前系列中没有可安全批量清理的历史旧版本（已自动保护最新版、同版本并存及版本未知/存在冲突的条目）。");
        if (!plan.skippedIndices.empty()) {
            msg += sysclean::i18n::Text(L"\n\n跳过原因：");
            size_t shown = 0;
            for (const auto& sk : plan.skippedIndices) {
                if (shown >= 6) {
                    msg += sysclean::i18n::Text(L"\n• ... 等共 ") + std::to_wstring(plan.skippedIndices.size()) + sysclean::i18n::Text(L" 项");
                    break;
                }
                msg += L"\n• " + sk.second;
                ++shown;
            }
        }
        sysclean::i18n::LocalizedMessageBox(hwnd_, msg.c_str(), sysclean::i18n::Text(L"SysClean — 批量清理预检提示"), MB_ICONINFORMATION | MB_OK);
        return;
    }

    std::vector<InstalledAppInfo> olds;
    olds.reserve(plan.cleanableIndices.size());
    uint64_t bytes = 0;
    for (size_t idx : plan.cleanableIndices) {
        olds.push_back(members[idx]);
        bytes += members[idx].estimatedBytes;
    }

    std::wstring newestDesc = plan.hasKnownNewest ? (L"v" + plan.newestVersion) : sysclean::i18n::Text(L"未知版本");
    std::wstring msg = sysclean::i18n::Text(L"将保留最新版本 ") + newestDesc +
                       sysclean::i18n::Text(L"（含并列最新版与版本未知保护项），并强力清理 ") + std::to_wstring(olds.size()) +
                       sysclean::i18n::Text(L" 个确认旧版本（预计释放 ") + FormatBytes(bytes) + L"）。";
    if (!plan.skippedIndices.empty()) {
        msg += sysclean::i18n::Text(L"\n另有 ") + std::to_wstring(plan.skippedIndices.size()) + sysclean::i18n::Text(L" 个条目因版本保护或路径/注册表冲突已自动跳过。");
    }
    if (olds.front().source == AppSourceKind::MsixAppx) {
        const auto machineCount = std::count_if(olds.begin(), olds.end(), [](const auto& app) {
            return app.isMachineScope;
        });
        msg += sysclean::i18n::Text(L"\n仅通过系统包管理器卸载。");
        if (machineCount) msg += sysclean::i18n::Text(L"其中 ") + std::to_wstring(machineCount) + sysclean::i18n::Text(L" 个系统级包将为所有用户卸载。");
        msg += sysclean::i18n::Text(L"是否继续？");
    } else {
        msg += sysclean::i18n::Text(L"\n\n将先执行全量盘点安全预检与 .reg 备份（备份失败将中止当前项），再清理文件与注册表。是否继续？");
    }
    if (sysclean::i18n::LocalizedMessageBox(hwnd_, msg.c_str(), sysclean::i18n::Text(L"SysClean — 清理历史旧版本"),
                    MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES) return;

    if (uninstWorker_.joinable()) uninstWorker_.join();
    activeUninstIsBatch_ = true;
    activeBatchApps_ = olds;
    pendingBatchRemovedIds_.clear();
    pendingBatchFreed_ = 0;
    g_uninstUi.ResetBatch(plan.skippedIndices.size());
    uninstCancel_.store(false);
    uninstBusy_ = true;
    activeUninstApp_ = members[0];
    uninstStatus_ = sysclean::i18n::Text(L"正在预检并清理 ") + std::to_wstring(olds.size()) + sysclean::i18n::Text(L" 个历史旧版本: ") + members[0].groupDisplayName;
    InvalidateRect(hwnd_, nullptr, FALSE);

    std::wstring backupDir = Engine::DefaultBackupDirectory();
    uninstWorker_ = std::thread([this, olds, backupDir]() {
        AppInventoryReport liveInv = ScanAllInstalledApps(uninstCancel_);
        for (const auto& o : olds) {
            if (uninstCancel_.load()) {
                std::lock_guard<std::mutex> lk(g_uninstUi.mtx);
                g_uninstUi.batchCancelled = true;
                break;
            }
            BatchLiveValidationResult liveVal = ValidateBatchTargetInLiveInventory(o, olds, liveInv.apps);
            if (!liveVal.valid) {
                std::lock_guard<std::mutex> lk(g_uninstUi.mtx);
                ++g_uninstUi.batchAttempted;
                ++g_uninstUi.batchAbortedPreflight;
                g_uninstUi.batchIssues.push_back(o.displayName + L" (v" + o.displayVersion + L"): " + liveVal.reason);
                continue;
            }
            ForceRemoveResult r = ForceManualUninstallApp(o, backupDir, liveInv.apps, uninstCancel_);
            RecordOperation(L"旧版本清理",o.displayName+L" "+o.displayVersion,r.succeeded?L"成功":L"未完成",r.filesRemoved,r.bytesReclaimed,0,r.message,r.regBackupFile);
            std::lock_guard<std::mutex> lk(g_uninstUi.mtx);
            ++g_uninstUi.batchAttempted;
            if (r.regBackupAttempted) {
                if (r.regBackupSucceeded) ++g_uninstUi.batchBackupSucceeded;
                else ++g_uninstUi.batchBackupFailed;
            }
            if (r.succeeded) {
                pendingBatchRemovedIds_.push_back(o.uniqueId);
                pendingBatchFreed_ += r.bytesReclaimed;
                ++g_uninstUi.batchSucceeded;
            } else {
                if (r.abortedByPreflight) ++g_uninstUi.batchAbortedPreflight;
                else if (r.abortedByBackup) ++g_uninstUi.batchAbortedBackup;
                else if (r.cancelled) g_uninstUi.batchCancelled = true;
                else ++g_uninstUi.batchFailedOther;
                g_uninstUi.batchIssues.push_back(o.displayName + L" (v" + o.displayVersion + L"): " + r.message);
            }
        }
        PostMessageW(hwnd_, WM_APP_UNINST_ACTION_DONE, 0, 0);
    });
}

void MainWindow::OnUninstScanDone() {
    if (uninstWorker_.joinable()) uninstWorker_.join();
    uninstScanning_ = false;
    uninstReport_ = std::move(pendingUninstReport_);
    ++uninstReportVersion_;
    ClampScroll();
    wchar_t buf[180] = {};
    swprintf(buf, 180, sysclean::i18n::Text(L"应用盘点完成 · 共 %zu 项 · 多版本并存系列 %zu 组 · 用时 %.2f 秒"),
             uninstReport_.apps.size(), uninstReport_.multiVersionAppCount, uninstReport_.durationSeconds);
    std::wstring banner;
    {
        std::lock_guard<std::mutex> lk(g_uninstUi.mtx);
        banner = g_uninstUi.lastActionBanner;
    }
    uninstStatus_ = banner.empty() ? std::wstring(buf) : (banner + L"  |  " + buf);
    InvalidateRect(hwnd_, nullptr, FALSE);
}

void MainWindow::OnUninstActionDone() {
    if (uninstWorker_.joinable()) uninstWorker_.join();
    uninstBusy_ = false;

    if (activeUninstIsBatch_) {
        activeUninstIsBatch_ = false;
        size_t removed = pendingBatchRemovedIds_.size();
        size_t totalPlanned = activeBatchApps_.size();
        uninstReport_.apps.erase(
            std::remove_if(uninstReport_.apps.begin(), uninstReport_.apps.end(), [&](const InstalledAppInfo& x) {
                return std::find(pendingBatchRemovedIds_.begin(), pendingBatchRemovedIds_.end(), x.uniqueId) != pendingBatchRemovedIds_.end();
            }),
            uninstReport_.apps.end());
        RecomputeFamilyCounts(uninstReport_);
        ++uninstReportVersion_;
        ClampScroll();

        size_t attempted = 0, abPreflight = 0, abBackup = 0, failedOther = 0, bkpOk = 0, bkpFail = 0, guardedSk = 0;
        bool cancelled = false;
        std::vector<std::wstring> issues;
        {
            std::lock_guard<std::mutex> lk(g_uninstUi.mtx);
            attempted = g_uninstUi.batchAttempted;
            abPreflight = g_uninstUi.batchAbortedPreflight;
            abBackup = g_uninstUi.batchAbortedBackup;
            failedOther = g_uninstUi.batchFailedOther;
            bkpOk = g_uninstUi.batchBackupSucceeded;
            bkpFail = g_uninstUi.batchBackupFailed;
            guardedSk = g_uninstUi.batchGuardedSkipped;
            cancelled = g_uninstUi.batchCancelled;
            issues = g_uninstUi.batchIssues;
        }

        std::wstring summary = sysclean::i18n::Text(L"批量清理: 成功 ") + std::to_wstring(removed) + L"/" + std::to_wstring(totalPlanned) +
                               sysclean::i18n::Text(L" 项（执行 ") + std::to_wstring(attempted) + sysclean::i18n::Text(L" 项），释放 ") + FormatBytes(pendingBatchFreed_);
        if (guardedSk > 0) summary += sysclean::i18n::Text(L"，预检保护跳过 ") + std::to_wstring(guardedSk) + sysclean::i18n::Text(L" 项");
        if (abPreflight > 0) summary += sysclean::i18n::Text(L"，冲突中止 ") + std::to_wstring(abPreflight) + sysclean::i18n::Text(L" 项");
        if (abBackup > 0) summary += sysclean::i18n::Text(L"，备份失败中止 ") + std::to_wstring(abBackup) + sysclean::i18n::Text(L" 项");
        if (failedOther > 0) summary += sysclean::i18n::Text(L"，失败 ") + std::to_wstring(failedOther) + sysclean::i18n::Text(L" 项");
        if (cancelled) summary += sysclean::i18n::Text(L"（已取消）");

        if (bkpOk > 0 && bkpFail == 0) summary += sysclean::i18n::Text(L" · 已备份 ") + std::to_wstring(bkpOk) + sysclean::i18n::Text(L" 份 .reg");
        else if (bkpOk > 0 && bkpFail > 0) summary += sysclean::i18n::Text(L" · .reg 备份成功 ") + std::to_wstring(bkpOk) + sysclean::i18n::Text(L"/失败 ") + std::to_wstring(bkpFail);
        else if (bkpFail > 0) summary += sysclean::i18n::Text(L" · .reg 备份失败");
        else summary += sysclean::i18n::Text(L" · 无注册表项需备份");

        {
            std::lock_guard<std::mutex> lk(g_uninstUi.mtx);
            g_uninstUi.lastActionBanner = summary;
        }
        uninstStatus_ = summary;
        activeBatchApps_.clear();

        if (!issues.empty() || cancelled) {
            std::wstring detail = summary + L"\n";
            size_t shown = 0;
            for (const auto& is : issues) {
                if (shown >= 6) {
                    detail += sysclean::i18n::Text(L"\n• ... 等共 ") + std::to_wstring(issues.size()) + sysclean::i18n::Text(L" 条明细");
                    break;
                }
                detail += L"\n• " + is;
                ++shown;
            }
            sysclean::i18n::LocalizedMessageBox(hwnd_, detail.c_str(), sysclean::i18n::Text(L"SysClean — 批量清理结果"), MB_ICONWARNING | MB_OK);
        }

        InvalidateRect(hwnd_, nullptr, FALSE);
        StartUninstallerScan();
        return;
    }

    if (!activeUninstWasForce_) {
        const auto& res = pendingOfficialRes_;
        if (res.cancelled) {
            uninstStatus_ = sysclean::i18n::Text(L"已取消卸载: ") + activeUninstApp_.displayName;
            {
                std::lock_guard<std::mutex> lk(g_uninstUi.mtx);
                g_uninstUi.lastActionBanner = uninstStatus_;
            }
            InvalidateRect(hwnd_, nullptr, FALSE);
            return;
        }
        if (activeUninstApp_.source == AppSourceKind::MsixAppx) {
            if (!res.launched || res.stillPresent || res.timedOut || res.exitCode != 0) {
                uninstStatus_ = res.message;
                {
                    std::lock_guard<std::mutex> lk(g_uninstUi.mtx);
                    g_uninstUi.lastActionBanner = uninstStatus_;
                }
                sysclean::i18n::LocalizedMessageBox(hwnd_, res.message.c_str(), sysclean::i18n::Text(L"SysClean — MSIX 卸载提示"), MB_ICONWARNING | MB_OK);
                InvalidateRect(hwnd_, nullptr, FALSE);
                StartUninstallerScan();
                return;
            }
            uninstStatus_ = sysclean::i18n::Text(L"MSIX 官方卸载已完成并校验移除: ") + activeUninstApp_.displayName;
        } else if (!res.launched || res.stillPresent) {
            std::wstring msg = sysclean::i18n::Text(L"官方卸载未完成或已失效：\n") + res.message +
                               sysclean::i18n::Text(L"\n\n目标：") + activeUninstApp_.displayName +
                               (activeUninstApp_.displayVersion.empty() ? L"" : (L" v" + activeUninstApp_.displayVersion)) +
                               (activeUninstApp_.installLocation.empty() ? L"" : (sysclean::i18n::Text(L"\n路径：") + activeUninstApp_.installLocation)) +
                               sysclean::i18n::Text(L"\n多版本共享配置默认保留。") +
                               sysclean::i18n::Text(L"\n\n是否立即对该版本执行「强力手动删除」？\n（将先进行安全冲突预检与 .reg 备份，再结束占用进程并删除目标）");
            if (sysclean::i18n::LocalizedMessageBox(hwnd_, msg.c_str(), sysclean::i18n::Text(L"SysClean — 转入强力手动删除"),
                            MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) == IDYES) {
                auto it = std::find_if(uninstReport_.apps.begin(), uninstReport_.apps.end(),
                                       [&](const InstalledAppInfo& x) { return x.uniqueId == activeUninstApp_.uniqueId; });
                if (it != uninstReport_.apps.end()) {
                    StartUninstallerAction(static_cast<size_t>(it - uninstReport_.apps.begin()), true);
                    return;
                }
            }
            uninstStatus_ = res.message;
            {
                std::lock_guard<std::mutex> lk(g_uninstUi.mtx);
                g_uninstUi.lastActionBanner = uninstStatus_;
            }
            InvalidateRect(hwnd_, nullptr, FALSE);
            return;
        } else if (res.exitCode != 0) {
            uninstStatus_ = sysclean::i18n::Text(L"官方卸载返回非零退出码 ") + std::to_wstring(res.exitCode) + L": " + activeUninstApp_.displayName;
        } else {
            uninstStatus_ = sysclean::i18n::Text(L"官方卸载已完成: ") + activeUninstApp_.displayName;
        }
        {
            std::lock_guard<std::mutex> lk(g_uninstUi.mtx);
            g_uninstUi.lastActionBanner = uninstStatus_;
        }
    } else {
        const auto& fr = pendingForceRes_;
        std::wstring bkpSuffix;
        if (!fr.regBackupFile.empty()) {
            bkpSuffix = sysclean::i18n::Text(L"（已备份: ") + GetFileName(fr.regBackupFile) + L"）";
        } else if (fr.regBackupAttempted && !fr.regBackupSucceeded) {
            bkpSuffix = sysclean::i18n::Text(L"（注册表备份失败，已中止）");
        } else if (fr.abortedByPreflight) {
            bkpSuffix = sysclean::i18n::Text(L"（预检保护拦截）");
        } else if (activeUninstApp_.source == AppSourceKind::MsixAppx) {
            bkpSuffix = sysclean::i18n::Text(L"（MSIX 系统包管理）");
        } else {
            bkpSuffix = sysclean::i18n::Text(L"（无注册表项需备份）");
        }
        uninstStatus_ = fr.message + bkpSuffix;
        {
            std::lock_guard<std::mutex> lk(g_uninstUi.mtx);
            g_uninstUi.lastActionBanner = uninstStatus_;
        }
        if (!fr.succeeded) {
            sysclean::i18n::LocalizedMessageBox(hwnd_, uninstStatus_.c_str(), sysclean::i18n::Text(L"SysClean 强力删除提示"), MB_ICONWARNING | MB_OK);
            InvalidateRect(hwnd_, nullptr, FALSE);
            return;
        }
    }

    // Immediately remove the uninstalled item in-place and recompute sibling counts
    const std::wstring removedFamily = activeUninstApp_.familyKey;
    uninstReport_.apps.erase(
        std::remove_if(uninstReport_.apps.begin(), uninstReport_.apps.end(),
                       [&](const InstalledAppInfo& x) { return x.uniqueId == activeUninstApp_.uniqueId; }),
        uninstReport_.apps.end());
    size_t remainingSiblings = 0;
    for (const auto& x : uninstReport_.apps) {
        if (!removedFamily.empty() && x.familyKey == removedFamily) ++remainingSiblings;
    }
    for (auto& x : uninstReport_.apps) {
        if (!removedFamily.empty() && x.familyKey == removedFamily) {
            x.siblingVersionCount = remainingSiblings;
        }
    }
    {
        std::unordered_map<std::wstring, size_t> fams;
        for (const auto& x : uninstReport_.apps) ++fams[x.familyKey];
        size_t mv = 0;
        for (const auto& kv : fams) {
            if (kv.second >= 2) ++mv;
        }
        uninstReport_.multiVersionAppCount = mv;
        ++uninstReportVersion_;
    }
    ClampScroll();

    // Only prompt for residue cleanup when the LAST non-MSIX version of a family is removed, and clean in-place (never switch tabs!)
    if (remainingSiblings == 0 && activeUninstApp_.source != AppSourceKind::MsixAppx) {
        auto residue = ScanPostUninstallResidue(activeUninstApp_, uninstCancel_);
        if (!residue.rules.empty()) {
            std::wstring listPreview;
            size_t shown = 0;
            for (const auto& r : residue.rules) {
                for (const auto& ci : r.items) {
                    if (shown < 6) {
                        listPreview += L"\n• " + ci.path + L" (" + FormatBytes(ci.sizeBytes) + L")";
                    }
                    ++shown;
                }
            }
            if (shown > 6) {
                listPreview += sysclean::i18n::Text(L"\n• ... 等共 ") + std::to_wstring(shown) + sysclean::i18n::Text(L" 项");
            }
            std::wstring q = sysclean::i18n::Text(L"已完成对「") + activeUninstApp_.displayName + sysclean::i18n::Text(L"」的卸载。\n\n"
                             L"检测到 ") + std::to_wstring(residue.TotalDiscoveredItems()) +
                             sysclean::i18n::Text(L" 项残留配置目录（共 ") + FormatBytes(residue.TotalDiscoveredBytes()) + L"）：" +
                             listPreview + sysclean::i18n::Text(L"\n\n是否直接在当前页一并清理这些残留目录？");
            if (sysclean::i18n::LocalizedMessageBox(hwnd_, q.c_str(), sysclean::i18n::Text(L"SysClean — 一并清理卸载残留"), MB_ICONQUESTION | MB_YESNO) == IDYES) {
                for (auto& r : residue.rules) {
                    for (auto& ci : r.items) ci.selected = true;
                }
                CleanOptions opts;
                opts.useRecycleBin = useRecycleBin_;
                opts.dryRun = false;
                opts.backupRegistry = true;
                opts.backupDirectory = Engine::DefaultBackupDirectory();
                auto cr = Engine().Clean(residue, opts, uninstCancel_);
                uninstStatus_ = sysclean::i18n::Text(L"已完成卸载并一并清理残留：释放 ") + FormatBytes(cr.bytesFreed) +
                                sysclean::i18n::Text(L"（成功 ") + std::to_wstring(cr.itemsCleaned) + sysclean::i18n::Text(L" 项") +
                                (cr.errorsCount > 0 ? (sysclean::i18n::Text(L"，失败 ") + std::to_wstring(cr.errorsCount) + sysclean::i18n::Text(L" 项")) : L"") + L"）";
                std::lock_guard<std::mutex> lk(g_uninstUi.mtx);
                g_uninstUi.lastActionBanner = uninstStatus_;
            }
        }
    }

    InvalidateRect(hwnd_, nullptr, FALSE);
    StartUninstallerScan();
}

bool MainWindow::HandleUninstallerClick(const HitRect& hit) {
    switch (hit.kind) {
        case HitKind::UninstRefresh:
            {
                std::lock_guard<std::mutex> lk(g_uninstUi.mtx);
                g_uninstUi.lastActionBanner.clear();
            }
            StartUninstallerScan();
            return true;
        case HitKind::UninstFilterSelect:
            uninstFilter_ = static_cast<UninstFilter>(hit.indexA);
            uninstScroll_ = 0.0f;
            InvalidateRect(hwnd_, nullptr, FALSE);
            return true;
        case HitKind::UninstSortSelect:
            uninstSort_ = static_cast<UninstSort>(hit.indexA);
            uninstScroll_ = 0.0f;
            InvalidateRect(hwnd_, nullptr, FALSE);
            return true;
        case HitKind::UninstSortMenu: {
            using sysclean::i18n::Text;
            POINT pt{};
            if (hit.rect.right > hit.rect.left && hit.rect.bottom > hit.rect.top) {
                pt.x = MulDiv(static_cast<int>(hit.rect.left + 0.5f), dpi_, 96);
                pt.y = MulDiv(static_cast<int>(hit.rect.bottom + 2.5f), dpi_, 96);
                ClientToScreen(hwnd_, &pt);
            } else {
                GetCursorPos(&pt);
            }
            std::vector<std::wstring> labels{Text(L"多版本优先"), Text(L"按大小"), Text(L"按名称")};
            int picked = Popup(labels, static_cast<int>(uninstSort_), pt);
            if (picked >= 1 && picked <= 3) {
                uninstSort_ = static_cast<UninstSort>(picked - 1);
                uninstScroll_ = 0.0f;
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return true;
        }
        case HitKind::UninstToggleGroup:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(renderedGroupKeys_.size())) {
                const std::wstring key = renderedGroupKeys_[hit.indexA];
                auto it = std::find(uninstCollapsedFamilies_.begin(), uninstCollapsedFamilies_.end(), key);
                if (it == uninstCollapsedFamilies_.end()) uninstCollapsedFamilies_.push_back(key);
                else uninstCollapsedFamilies_.erase(it);
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return true;
        case HitKind::UninstBatchCleanOld:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(renderedGroupKeys_.size())) {
                StartUninstallerBatchCleanOld(renderedGroupKeys_[hit.indexA]);
            }
            return true;
        case HitKind::UninstOfficialRun:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(uninstReport_.apps.size())) {
                const auto& app = uninstReport_.apps[hit.indexA];
                std::wstring msg = sysclean::i18n::Text(L"外部卸载程序不受 SysClean 白名单控制。\n即将启动官方卸载程序：\n") + app.displayName +
                                   (app.displayVersion.empty() ? L"" : (L" (v" + app.displayVersion + L")")) +
                                   sysclean::i18n::Text(L"\n\n若卸载器失效或卸载后仍有残留，SysClean 会提示您切换为「强力手动删除」。是否继续？");
                if (app.source == AppSourceKind::MsixAppx) {
                    msg = sysclean::i18n::Text(L"将通过系统包管理器卸载 ") + app.packageId +
                          (app.isMachineScope ? sysclean::i18n::Text(L"\n此操作会影响所有用户。") : sysclean::i18n::Text(L"\n此操作仅影响当前用户。")) +
                          sysclean::i18n::Text(L"是否继续？");
                }
                if (sysclean::i18n::LocalizedMessageBox(hwnd_, msg.c_str(), sysclean::i18n::Text(L"SysClean 标准卸载"), MB_ICONQUESTION | MB_YESNO | MB_DEFBUTTON2) == IDYES) {
                    StartUninstallerAction(static_cast<size_t>(hit.indexA), false);
                }
            }
            return true;
        case HitKind::UninstForceDelete: {
            const int appIndex = hit.indexA;
            if (appIndex < 0 || appIndex >= static_cast<int>(uninstReport_.apps.size())) return true;
            const auto appSnapshot = uninstReport_.apps[appIndex];
            const std::wstring targetPath = appSnapshot.installLocation.empty() ? appSnapshot.packageId : appSnapshot.installLocation;
            const bool hasDir = !appSnapshot.installLocation.empty();
            std::vector<std::wstring> labels;
            std::vector<int> actions;
            if (!targetPath.empty()) {
                labels.push_back(sysclean::i18n::Text(L"复制完整路径"));
                actions.push_back(2);
            }
            if (hasDir) {
                labels.push_back(sysclean::i18n::Text(L"打开所在目录"));
                actions.push_back(3);
            }
            labels.push_back(sysclean::i18n::Text(L"强力删除"));
            actions.push_back(1);
            POINT pt{};
            if (hit.rect.right > hit.rect.left && hit.rect.bottom > hit.rect.top) {
                pt.x = MulDiv(static_cast<int>(hit.rect.left + 0.5f), dpi_, 96);
                pt.y = MulDiv(static_cast<int>(hit.rect.bottom + 2.5f), dpi_, 96);
                ClientToScreen(hwnd_, &pt);
            } else {
                GetCursorPos(&pt);
            }
            int picked = Popup(labels, -1, pt);
            if (picked <= 0 || picked > static_cast<int>(actions.size())) return true;
            int action = actions[picked - 1];
            if (action == 2) {
                CopyTextToClipboard(hwnd_, targetPath);
                uninstStatus_ = sysclean::i18n::Text(L"已复制路径到剪贴板");
                InvalidateRect(hwnd_, nullptr, FALSE);
                return true;
            }
            if (action == 3) {
                OpenPathInExplorer(appSnapshot.installLocation, false);
                return true;
            }
            if (appIndex >= 0 && appIndex < static_cast<int>(uninstReport_.apps.size())) {
                const auto& app = uninstReport_.apps[appIndex];
                std::wstring msg;
                if (app.source == AppSourceKind::MsixAppx) {
                    msg = sysclean::i18n::Text(L"确认通过系统包管理器卸载该 MSIX 应用？\n\n"
                          L"目标：") + app.displayName +
                          (app.displayVersion.empty() ? L"" : (L" (v" + app.displayVersion + L")")) +
                          sysclean::i18n::Text(L"\n包标识：") + app.packageId +
                          (app.isMachineScope ? sysclean::i18n::Text(L"\n此操作会影响所有用户。") : sysclean::i18n::Text(L"\n此操作仅影响当前用户。")) +
                          sysclean::i18n::Text(L"\n\n将仅调用系统包管理器 (Remove-AppxPackage) 并校验完整包已移除，不会手动删除 WindowsApps、用户共享数据或注册表。是否继续？");
                } else {
                    msg = sysclean::i18n::Text(L"⚠ 确认执行「强力手动删除」？\n\n"
                          L"目标：") + app.displayName +
                          (app.displayVersion.empty() ? L"" : (L" (v" + app.displayVersion + L")")) +
                          sysclean::i18n::Text(L"\n路径：") + (app.installLocation.empty() ? app.packageId : app.installLocation) +
                          sysclean::i18n::Text(L"\n多版本共享配置默认保留。") +
                          sysclean::i18n::Text(L"\n\n将依次执行：\n"
                          L"1. 全量盘点安全预检（检测路径/重解析点/注册表冲突）\n"
                          L"2. 自动导出卸载注册表 .reg 备份（失败将自动中止）\n"
                          L"3. 结束占用进程并强制删除目标与相关快捷方式\n"
                          L"4. 清理卸载注册表键\n\n是否继续？");
                }
                if (sysclean::i18n::LocalizedMessageBox(hwnd_, msg.c_str(), sysclean::i18n::Text(L"SysClean — 强力删除确认"),
                                MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) == IDYES) {
                    StartUninstallerAction(static_cast<size_t>(appIndex), true);
                }
            }
            return true;
        }
        default:
            return false;
    }
}

} // namespace sysclean::ui
