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

const wchar_t* SourceBadgeText(AppSourceKind src, bool isMsi) {
    switch (src) {
        case AppSourceKind::Win32Msi: return isMsi ? L"MSI" : L"Win32";
        case AppSourceKind::MsixAppx: return L"MSIX";
        case AppSourceKind::CliPackage: return L"NPM CLI";
        case AppSourceKind::OrphanVersion: return sysclean::i18n::Text(L"历史旧版");
    }
    return sysclean::i18n::Text(L"应用");
}

bool AppMatchesFilterAndSearch(
    const InstalledAppInfo& a,
    int filterIdx,
    std::wstring_view qLower) {
    if (filterIdx == 1 && a.siblingVersionCount < 2) return false;
    if (filterIdx == 2 && a.source != AppSourceKind::Win32Msi) return false;
    if (filterIdx == 3 && a.source != AppSourceKind::MsixAppx) return false;
    if (filterIdx == 4 && a.source != AppSourceKind::CliPackage && a.source != AppSourceKind::OrphanVersion) return false;

    if (qLower.empty()) return true;
    std::wstring hay = ToLower(a.displayName + L" " + a.packageId + L" " + a.familyKey + L" " +
                               a.publisher + L" " + a.displayVersion + L" " + a.installLocation);
    return hay.find(qLower) != std::wstring::npos;
}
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

float MeasureTextWidth(IDWriteFactory* factory, IDWriteTextFormat* fmt, const wchar_t* text) {
    if (!text || !*text) return 0.0f;
    const size_t len = wcslen(text);
    if (!factory || !fmt) return static_cast<float>(len) * 8.0f;
    IDWriteTextLayout* layout = nullptr;
    float w = static_cast<float>(len) * 8.0f;
    if (SUCCEEDED(factory->CreateTextLayout(text, static_cast<UINT32>(len), fmt, 800.0f, 32.0f, &layout)) && layout) {
        DWRITE_TEXT_METRICS m = {};
        if (SUCCEEDED(layout->GetMetrics(&m))) w = m.widthIncludingTrailingWhitespace;
        layout->Release();
    }
    return w;
}

std::vector<float> AllocateTabWidths(IDWriteFactory* factory, IDWriteTextFormat* fmt,
                                     const std::vector<const wchar_t*>& labels, float totalW) {
    std::vector<float> ideal;
    ideal.reserve(labels.size());
    float sum = 0.0f;
    for (const wchar_t* s : labels) {
        float iw = std::max(68.0f, MeasureTextWidth(factory, fmt, s) + 26.0f);
        ideal.push_back(iw);
        sum += iw;
    }
    std::vector<float> out(labels.size(), 0.0f);
    if (sum <= totalW && sum > 0.0f) {
        float extra = (totalW - sum) / static_cast<float>(labels.size());
        for (size_t i = 0; i < labels.size(); ++i) out[i] = ideal[i] + extra;
    } else if (sum > 0.0f) {
        float scale = totalW / sum;
        for (size_t i = 0; i < labels.size(); ++i) out[i] = ideal[i] * scale;
    }
    return out;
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

void MainWindow::DrawUninstallerHeader(float w, float centerLeft, float centerRight) {
    (void)centerRight;
    float pad = DipWidth() < 1000.0f ? 16.0f : 24.0f;
    bool busy = uninstScanning_ || uninstBusy_;
    const wchar_t* ctaLabel = busy ? sysclean::i18n::Text(L"正在处理...") : sysclean::i18n::Text(L"刷新应用列表");
    float ctaW = std::clamp(MeasureTextWidth(dwriteFactory_, fmtCenterBtn_, ctaLabel) + 32.0f, 148.0f, 240.0f);
    D2D1_RECT_F cta = D2D1::RectF(w - pad - ctaW, 20.0f, w - pad, 56.0f);
    DrawTextLine(sysclean::i18n::Text(L"应用卸载"), D2D1::RectF(centerLeft, 20.0f, cta.left - 16.0f, 56.0f), fmtPage_, palette_.textPrimary);
    int idx = static_cast<int>(hits_.size());
    if (!busy) hits_.push_back({cta, HitKind::UninstRefresh, -1, -1});
    DrawButton(cta, ctaLabel, true, false, !busy && hoveredHit_ == idx, fmtCenterBtn_, busy);
}

void MainWindow::DrawUninstallerSidebar(float h) { (void)h; }

void MainWindow::DrawUninstallerInspector(float w, float h) {
    using sysclean::i18n::Text;
    float left = 0.0f;
    float padX = DipWidth() < 1000.0f ? 16.0f : 24.0f;
    float top = kHeaderHeight + 1.0f;
    float bottom = h - kStatusBarHeight;

    const struct { UninstFilter value; const wchar_t* label; } tabs[] = {
        {UninstFilter::All, L"全部"}, {UninstFilter::MultiVersion, L"多版本"},
        {UninstFilter::Win32Msi, L"Win32/MSI"}, {UninstFilter::MsixAppx, L"MSIX"},
        {UninstFilter::CliOrphan, L"CLI 与旧版残留"}};
    std::vector<const wchar_t*> tabLabels;
    for (const auto& t : tabs) tabLabels.push_back(Text(t.label));
    std::vector<float> tabWidths = AllocateTabWidths(dwriteFactory_, fmtBadge_, tabLabels, std::max(260.0f, w - padX * 2.0f));
    float tabX = padX;
    for (size_t ti = 0; ti < 5; ++ti) {
        D2D1_RECT_F rect = D2D1::RectF(tabX, top, tabX + tabWidths[ti], top + 40.0f);
        int idx = static_cast<int>(hits_.size());
        hits_.push_back({rect, HitKind::UninstFilterSelect, static_cast<int>(tabs[ti].value), -1});
        DrawTab(rect, tabLabels[ti], uninstFilter_ == tabs[ti].value, hoveredHit_ == idx);
        tabX += tabWidths[ti];
    }
    top += 40.0f;

    D2D1_RECT_F tb = D2D1::RectF(left, top, w, top + kToolbarHeight);
    brush_->SetColor(palette_.windowBg.ToD2D());
    rt_->FillRectangle(tb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(left, tb.bottom), D2D1::Point2F(w, tb.bottom), brush_, 1.0f);

    // Measure sort buttons dynamically; collapse into dropdown when narrow
    const wchar_t* lblMulti = Text(L"多版本优先");
    const wchar_t* lblSize = Text(L"按大小");
    const wchar_t* lblName = Text(L"按名称");
    float wMulti = std::clamp(MeasureTextWidth(dwriteFactory_, fmtBadge_, lblMulti) + 24.0f, 78.0f, 168.0f);
    float wSize = std::clamp(MeasureTextWidth(dwriteFactory_, fmtBadge_, lblSize) + 24.0f, 68.0f, 124.0f);
    float wName = std::clamp(MeasureTextWidth(dwriteFactory_, fmtBadge_, lblName) + 24.0f, 68.0f, 124.0f);
    float totalSortW = wMulti + 6.0f + wSize + 6.0f + wName;
    float searchLeft = left + padX;
    bool compactSort = (w - padX * 2.0f - totalSortW - 16.0f) < 230.0f;

    float sortLeft = w - padX;
    if (compactSort) {
        const wchar_t* curSortLbl = (uninstSort_ == UninstSort::MultiThenSize) ? lblMulti
                                  : (uninstSort_ == UninstSort::SizeDesc) ? lblSize : lblName;
        std::wstring dropLbl = std::wstring(Text(L"排序: ")) + curSortLbl + L" ▾";
        float dropW = std::clamp(MeasureTextWidth(dwriteFactory_, fmtBadge_, dropLbl.c_str()) + 26.0f, 120.0f, 220.0f);
        D2D1_RECT_F sDrop = D2D1::RectF(w - padX - dropW, tb.top + 10.0f, w - padX, tb.bottom - 10.0f);
        int iD = static_cast<int>(hits_.size());
        hits_.push_back({sDrop, HitKind::UninstSortMenu, -1, -1});
        DrawButton(sDrop, dropLbl.c_str(), false, false, hoveredHit_ == iD, fmtBadge_);
        sortLeft = sDrop.left;
    } else {
        D2D1_RECT_F sName = D2D1::RectF(w - padX - wName, tb.top + 10.0f, w - padX, tb.bottom - 10.0f);
        D2D1_RECT_F sSize = D2D1::RectF(sName.left - 6.0f - wSize, tb.top + 10.0f, sName.left - 6.0f, tb.bottom - 10.0f);
        D2D1_RECT_F sMulti = D2D1::RectF(sSize.left - 6.0f - wMulti, tb.top + 10.0f, sSize.left - 6.0f, tb.bottom - 10.0f);
        int iN = static_cast<int>(hits_.size()); hits_.push_back({sName, HitKind::UninstSortSelect, static_cast<int>(UninstSort::NameAsc), -1});
        int iS = static_cast<int>(hits_.size()); hits_.push_back({sSize, HitKind::UninstSortSelect, static_cast<int>(UninstSort::SizeDesc), -1});
        int iM = static_cast<int>(hits_.size()); hits_.push_back({sMulti, HitKind::UninstSortSelect, static_cast<int>(UninstSort::MultiThenSize), -1});
        DrawButton(sMulti, lblMulti, uninstSort_ == UninstSort::MultiThenSize, false, hoveredHit_ == iM, fmtBadge_);
        DrawButton(sSize, lblSize, uninstSort_ == UninstSort::SizeDesc, false, hoveredHit_ == iS, fmtBadge_);
        DrawButton(sName, lblName, uninstSort_ == UninstSort::NameAsc, false, hoveredHit_ == iN, fmtBadge_);
        sortLeft = sMulti.left;
    }

    // Search box (left-aligned, 240-360 DIP ideal per Doc 03)
    float searchRight = std::min(searchLeft + 360.0f, sortLeft - 14.0f);
    if (searchRight - searchLeft >= 110.0f) {
        D2D1_RECT_F sbox = D2D1::RectF(searchLeft, tb.top + 9.0f, searchRight, tb.bottom - 9.0f);
        hits_.push_back({sbox, HitKind::SearchBox, -1, -1});
        FillRounded(sbox, 6.0f, palette_.cardBg);
        StrokeRounded(sbox, 6.0f, searchFocused_ ? palette_.accent : palette_.borderStrong, searchFocused_ ? 1.5f : 1.0f);

        float mx = sbox.left + 14.0f;
        float my = (sbox.top + sbox.bottom) * 0.5f;
        brush_->SetColor(searchFocused_ ? palette_.accent.ToD2D() : palette_.textMuted.ToD2D());
        rt_->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(mx - 1.0f, my - 1.0f), 4.6f, 4.6f), brush_, 1.5f);
        rt_->DrawLine(D2D1::Point2F(mx + 2.4f, my + 2.4f), D2D1::Point2F(mx + 6.0f, my + 6.0f), brush_, 1.5f);

        float textRight = uninstSearchQuery_.empty() ? (sbox.right - 10.0f) : (sbox.right - 26.0f);
        D2D1_RECT_F textRect = D2D1::RectF(sbox.left + 26.0f, sbox.top, textRight, sbox.bottom);
        if (uninstSearchQuery_.empty()) {
            DrawTextLine(Text(L"搜索应用 / 包名 / 版本，如 codex"), textRect, fmtCaption_, palette_.textMuted);
        } else {
            DrawTextLine(uninstSearchQuery_, textRect, fmtBody_, palette_.textPrimary);
            D2D1_RECT_F clrBtn = D2D1::RectF(sbox.right - 24.0f, sbox.top + 3.0f, sbox.right - 3.0f, sbox.bottom - 3.0f);
            int cIdx = static_cast<int>(hits_.size());
            hits_.push_back({clrBtn, HitKind::SearchClearButton, -1, -1});
            DrawTextLine(L"×", clrBtn, fmtCenterBtn_, hoveredHit_ == cIdx ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
        }
        if (searchFocused_ && caretVisible_) {
            float caretX = textRect.left;
            if (!uninstSearchQuery_.empty()) {
                IDWriteTextLayout* layout = nullptr;
                if (SUCCEEDED(dwriteFactory_->CreateTextLayout(uninstSearchQuery_.c_str(), static_cast<UINT32>(uninstSearchQuery_.size()),
                                                               fmtBody_, textRect.right - textRect.left + 40.0f, 24.0f, &layout)) && layout) {
                    DWRITE_TEXT_METRICS m = {};
                    if (SUCCEEDED(layout->GetMetrics(&m))) {
                        caretX = std::min(textRect.right, textRect.left + m.widthIncludingTrailingWhitespace + 1.0f);
                    }
                    layout->Release();
                }
            }
            brush_->SetColor(palette_.accent.ToD2D());
            rt_->DrawLine(D2D1::Point2F(caretX, sbox.top + 7.0f), D2D1::Point2F(caretX, sbox.bottom - 7.0f), brush_, 1.4f);
        }
    }

    // Build visual groups (all versions of a matching family are always shown together), cached until inputs change.
    std::wstring qLower = ToLowerTrim(uninstSearchQuery_);
    if (!uninstGroupsValid_ ||
        uninstGroupsVersion_ != uninstReportVersion_ ||
        uninstGroupsAppCount_ != uninstReport_.apps.size() ||
        uninstGroupsFilter_ != uninstFilter_ ||
        uninstGroupsSort_ != uninstSort_ ||
        uninstGroupsQueryLower_ != qLower) {
        uninstGroupsCache_.clear();
        std::unordered_map<std::wstring, size_t> keyToGroup;
        std::unordered_map<std::wstring, bool> famMatch;
        for (const auto& a : uninstReport_.apps) {
            if (AppMatchesFilterAndSearch(a, static_cast<int>(uninstFilter_), qLower)) famMatch[a.familyKey] = true;
        }
        for (size_t i = 0; i < uninstReport_.apps.size(); ++i) {
            const auto& a = uninstReport_.apps[i];
            if (!famMatch.count(a.familyKey)) continue;
            auto it = keyToGroup.find(a.familyKey);
            if (it == keyToGroup.end()) {
                keyToGroup[a.familyKey] = uninstGroupsCache_.size();
                UninstVisualGroup g;
                g.key = a.familyKey;
                g.title = a.groupDisplayName.empty() ? a.displayName : a.groupDisplayName;
                uninstGroupsCache_.push_back(std::move(g));
                it = keyToGroup.find(a.familyKey);
            }
            uninstGroupsCache_[it->second].idx.push_back(i);
            uninstGroupsCache_[it->second].total += a.estimatedBytes;
        }
        for (auto& g : uninstGroupsCache_) {
            std::stable_sort(g.idx.begin(), g.idx.end(), [&](size_t x, size_t y) {
                const auto& ax = uninstReport_.apps[x];
                const auto& ay = uninstReport_.apps[y];
                int c = CompareVersionStrings(ax.displayVersion, ay.displayVersion);
                if (c != 0) return c > 0;
                return (ax.source == AppSourceKind::OrphanVersion) < (ay.source == AppSourceKind::OrphanVersion);
            });
        }
        std::sort(uninstGroupsCache_.begin(), uninstGroupsCache_.end(), [&](const UninstVisualGroup& a, const UninstVisualGroup& b) {
            if (uninstSort_ == UninstSort::NameAsc) return ToLower(a.title) < ToLower(b.title);
            if (uninstSort_ == UninstSort::MultiThenSize) {
                bool am = a.idx.size() >= 2, bm = b.idx.size() >= 2;
                if (am != bm) return am > bm;
            }
            return a.total > b.total;
        });
        uninstGroupsValid_ = true;
        uninstGroupsVersion_ = uninstReportVersion_;
        uninstGroupsAppCount_ = uninstReport_.apps.size();
        uninstGroupsFilter_ = uninstFilter_;
        uninstGroupsSort_ = uninstSort_;
        uninstGroupsQueryLower_ = qLower;
    }
    const auto& groups = uninstGroupsCache_;
    renderedGroupKeys_.clear();

    D2D1_RECT_F view = D2D1::RectF(left, tb.bottom, w, bottom);
    rt_->PushAxisAlignedClip(view, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    float cardW = (w - left) - padX * 2.0f - 10.0f;
    float startY = view.top + 14.0f;
    float y = startY - uninstScroll_;
    bool busy = uninstScanning_ || uninstBusy_;

    const wchar_t* offLbl = Text(L"标准卸载");
    const wchar_t* moreLbl = Text(L"更多");
    float offBtnW = std::clamp(MeasureTextWidth(dwriteFactory_, fmtBadge_, offLbl) + 24.0f, 80.0f, 160.0f);
    float moreBtnW = std::clamp(MeasureTextWidth(dwriteFactory_, fmtBadge_, moreLbl) + 22.0f, 58.0f, 92.0f);
    float sizeColW = 86.0f;
    float actionsTotalW = offBtnW + 8.0f + moreBtnW + 12.0f;

    auto drawActionButtons = [&](const D2D1_RECT_F& row, size_t idx, const InstalledAppInfo& app) {
        float cy = (row.top + row.bottom) * 0.5f;
        D2D1_RECT_F bFrc = D2D1::RectF(row.right - 12.0f - moreBtnW, cy - 15.0f, row.right - 12.0f, cy + 15.0f);
        D2D1_RECT_F bOff = D2D1::RectF(bFrc.left - 8.0f - offBtnW, cy - 15.0f, bFrc.left - 8.0f, cy + 15.0f);
        bool offDisabled = busy || (app.source == AppSourceKind::OrphanVersion && app.uninstallCommand.empty());
        int iOff = -1;
        if (!offDisabled) iOff = PushClippedHit(bOff, view, HitKind::UninstOfficialRun, static_cast<int>(idx), -1);
        int iFrc = -1;
        if (!busy) iFrc = PushClippedHit(bFrc, view, HitKind::UninstForceDelete, static_cast<int>(idx), -1);
        DrawButton(bOff, offLbl, false, false, iOff >= 0 && hoveredHit_ == iOff, fmtBadge_, offDisabled);
        DrawButton(bFrc, moreLbl, false, false, iFrc >= 0 && hoveredHit_ == iFrc, fmtBadge_, busy);
    };

    for (const auto& g : groups) {
        if (g.idx.size() == 1) {
            size_t idx = g.idx[0];
            const auto& app = uninstReport_.apps[idx];
            D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 60.0f);
            if (row.bottom >= view.top - 16.0f && row.top <= view.bottom + 16.0f) {
                FillRounded(row, 8.0f, palette_.cardBg);
                StrokeRounded(row, 8.0f, palette_.border, 1.0f);
                bool showVer = !app.displayVersion.empty() &&
                               ToLower(app.displayName).find(ToLower(app.displayVersion)) == std::wstring::npos;
                std::wstring title = app.displayName + (showVer ? (L"  v" + app.displayVersion) : L"");

                float rightLimit = row.right - actionsTotalW;
                if (app.estimatedBytes > 0) {
                    DrawTextLine(FormatBytes(app.estimatedBytes),
                                 D2D1::RectF(rightLimit - sizeColW, row.top, rightLimit - 10.0f, row.bottom),
                                 fmtRightBody_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                    rightLimit -= sizeColW + 6.0f;
                }

                float px = rightLimit;
                DrawPillBadge(px, row.top + 18.0f, SourceBadgeText(app.source, app.isMsi), palette_.accent, palette_.accentSoft, false);
                if (app.uninstallerMissing) DrawPillBadge(px, row.top + 18.0f, Text(L"卸载器失效"), palette_.deep, palette_.deepSoft, false);

                float titleRight = std::max(row.left + 80.0f, px - 6.0f);
                DrawTextLine(title, D2D1::RectF(row.left + 14.0f, row.top + 7.0f, titleRight, row.top + 28.0f), fmtBodyBold_, palette_.textPrimary);

                std::wstring sub = (app.publisher.empty() ? Text(L"未知厂商") : app.publisher) + L" · " +
                                   (app.installLocation.empty() ? app.packageId : app.installLocation);
                DrawTextLine(sub, D2D1::RectF(row.left + 14.0f, row.top + 31.0f, rightLimit - 6.0f, row.top + 51.0f), fmtMono_, palette_.textMuted);
                drawActionButtons(row, idx, app);
            }
            y += 66.0f;
            continue;
        }

        // Multi-version group card
        bool collapsed = std::find(uninstCollapsedFamilies_.begin(), uninstCollapsedFamilies_.end(), g.key) != uninstCollapsedFamilies_.end();
        const float kHdrH = 56.0f, kSubH = 56.0f;
        float cardH = kHdrH + (collapsed ? 0.0f : (g.idx.size() * kSubH + 8.0f));
        D2D1_RECT_F card = D2D1::RectF(left + padX, y, left + padX + cardW, y + cardH);
        if (card.bottom >= view.top - 16.0f && card.top <= view.bottom + 16.0f) {
            FillRounded(card, 8.0f, palette_.cardBg);
            StrokeRounded(card, 8.0f, palette_.border, 1.0f);

            std::vector<InstalledAppInfo> members;
            members.reserve(g.idx.size());
            for (size_t idx : g.idx) members.push_back(uninstReport_.apps[idx]);
            BatchOldVersionPlan plan = PlanBatchVersionsOnly(members);
            bool allCleanableOrphan = !plan.cleanableIndices.empty();
            for (size_t ci : plan.cleanableIndices) {
                if (members[ci].source != AppSourceKind::OrphanVersion) {
                    allCleanableOrphan = false;
                    break;
                }
            }

            D2D1_RECT_F hdr = D2D1::RectF(card.left, card.top, card.right, card.top + kHdrH);
            int groupSlot = static_cast<int>(renderedGroupKeys_.size());
            renderedGroupKeys_.push_back(g.key);
            int iHdr = PushClippedHit(hdr, view, HitKind::UninstToggleGroup, groupSlot, -1);
            if (iHdr >= 0 && hoveredHit_ == iHdr) FillRounded(hdr, 8.0f, palette_.cardHoverBg);

            float hpx = hdr.right - 14.0f;
            if (allCleanableOrphan && !busy) {
                std::wstring lbl = plan.cleanableIndices.size()==1 ? Text(L"清理 1 个旧版") :
                    std::wstring(Text(L"清理 ")) + std::to_wstring(plan.cleanableIndices.size()) + Text(L" 个旧版");
                float bbW = std::clamp(MeasureTextWidth(dwriteFactory_, fmtBadge_, lbl.c_str()) + 26.0f, 108.0f, 196.0f);
                D2D1_RECT_F bb = D2D1::RectF(hdr.right - 14.0f - bbW, hdr.top + 13.0f, hdr.right - 14.0f, hdr.bottom - 13.0f);
                int iB = PushClippedHit(bb, view, HitKind::UninstBatchCleanOld, groupSlot, -1);
                DrawButton(bb, lbl.c_str(), true, true, iB >= 0 && hoveredHit_ == iB, fmtBadge_);
                hpx = bb.left - 10.0f;
            }
            std::wstring pill = std::wstring(Text(L"并存 ")) + std::to_wstring(g.idx.size()) + Text(L" 个版本");
            DrawPillBadge(hpx, hdr.top + kHdrH * 0.5f, pill.c_str(), palette_.moderate, palette_.moderateSoft, false);
            float hdrTextRight = std::max(card.left + 110.0f, hpx - 6.0f);

            DrawTextLine(collapsed ? L"▸" : L"▾", D2D1::RectF(card.left + 12.0f, hdr.top, card.left + 30.0f, hdr.bottom),
                         fmtCenterBtn_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_CENTER);
            DrawTextLine(g.title, D2D1::RectF(card.left + 36.0f, hdr.top + 7.0f, hdrTextRight, hdr.top + 29.0f), fmtBodyBold_, palette_.textPrimary);
            std::wstring newestLabel = plan.hasKnownNewest ? (L"v" + plan.newestVersion) : Text(L"版本未知");
            std::wstring subt = std::wstring(Text(L"本机并存 ")) + std::to_wstring(g.idx.size()) + Text(L" 个版本 · 最新 ") + newestLabel +
                                Text(L" · 共占用 ") + FormatBytes(g.total);
            DrawTextLine(subt, D2D1::RectF(card.left + 36.0f, hdr.top + 30.0f, hdrTextRight, hdr.top + 50.0f), fmtCaption_, palette_.textSecondary);

            if (!collapsed) {
                brush_->SetColor(palette_.divider.ToD2D());
                rt_->DrawLine(D2D1::Point2F(card.left + 14.0f, hdr.bottom), D2D1::Point2F(card.right - 14.0f, hdr.bottom), brush_, 1.0f);
                if (card.bottom - 8.0f > hdr.bottom + 6.0f) {
                    rt_->DrawLine(D2D1::Point2F(card.left + 21.0f, hdr.bottom + 6.0f),
                                  D2D1::Point2F(card.left + 21.0f, card.bottom - 8.0f), brush_, 1.5f);
                }
                float sy = hdr.bottom + 4.0f;
                for (size_t k = 0; k < g.idx.size(); ++k) {
                    size_t idx = g.idx[k];
                    const auto& app = uninstReport_.apps[idx];
                    D2D1_RECT_F row = D2D1::RectF(card.left + 32.0f, sy, card.right - 10.0f, sy + kSubH - 4.0f);
                    FillRounded(row, 6.0f, palette_.itemRowBg);

                    float rightLimit = row.right - actionsTotalW;
                    if (app.estimatedBytes > 0) {
                        DrawTextLine(FormatBytes(app.estimatedBytes),
                                     D2D1::RectF(rightLimit - sizeColW, row.top, rightLimit - 10.0f, row.bottom),
                                     fmtRightBody_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                        rightLimit -= sizeColW + 6.0f;
                    }

                    float px = rightLimit;
                    VersionRole role = (k < plan.roles.size()) ? plan.roles[k] : VersionRole::Unknown;
                    if (role == VersionRole::Newest) {
                        DrawPillBadge(px, row.top + 15.0f, Text(L"最新当前版"), palette_.safe, palette_.safeSoft, false);
                    } else if (role == VersionRole::TiedNewest) {
                        DrawPillBadge(px, row.top + 15.0f, Text(L"同版并存·保护"), palette_.safe, palette_.safeSoft, false);
                    } else if (role == VersionRole::Unknown) {
                        DrawPillBadge(px, row.top + 15.0f, Text(L"版本未知·保护"), palette_.moderate, palette_.moderateSoft, false);
                    } else {
                        DrawPillBadge(px, row.top + 15.0f, Text(L"历史旧版本"), palette_.moderate, palette_.moderateSoft, false);
                    }
                    if (app.source != AppSourceKind::OrphanVersion)
                        DrawPillBadge(px, row.top + 15.0f, SourceBadgeText(app.source, app.isMsi), palette_.accent, palette_.accentSoft, false);
                    if (app.uninstallerMissing) DrawPillBadge(px, row.top + 15.0f, Text(L"卸载器失效"), palette_.deep, palette_.deepSoft, false);

                    std::wstring vt = L"v" + (app.displayVersion.empty() ? std::wstring(L"?") : app.displayVersion);
                    if (app.displayName != g.title && app.source != AppSourceKind::OrphanVersion &&
                        ToLower(app.displayName).find(ToLower(g.title)) == std::wstring::npos) {
                        vt += L"  (" + app.displayName + L")";
                    }
                    float vtRight = std::max(row.left + 80.0f, px - 6.0f);
                    DrawTextLine(vt, D2D1::RectF(row.left + 12.0f, row.top + 5.0f, vtRight, row.top + 26.0f),
                                 fmtBodyBold_, palette_.textPrimary);

                    DrawTextLine(app.installLocation.empty() ? app.packageId : app.installLocation,
                                 D2D1::RectF(row.left + 12.0f, row.top + 27.0f, rightLimit - 6.0f, row.bottom - 3.0f), fmtMono_, palette_.textMuted);
                    drawActionButtons(row, idx, app);
                    sy += kSubH;
                }
            }
        }
        y += cardH + 12.0f;
    }

    if (uninstScanning_ && groups.empty()) {
        DrawTextLine(Text(L"正在扫描..."), D2D1::RectF(view.left + padX, view.top + 110.0f, view.right - padX, view.top + 146.0f),
                     fmtTitle_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_CENTER);
        y += 160.0f;
    } else if (groups.empty()) {
        std::wstring empty = !qLower.empty() ? (Text(L"未找到匹配 \"") + uninstSearchQuery_ + Text(L"\" 的应用或版本")) : Text(L"当前筛选条件下暂无条目");
        DrawTextLine(empty, D2D1::RectF(view.left + padX, view.top + 100.0f, view.right - padX, view.top + 136.0f),
                     fmtTitle_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
        if (!qLower.empty() || uninstFilter_ != UninstFilter::All) {
            const wchar_t* clrLbl = !qLower.empty() ? Text(L"清空筛选") : Text(L"显示全部");
            float bw = std::clamp(MeasureTextWidth(dwriteFactory_, fmtBadge_, clrLbl) + 28.0f, 96.0f, 160.0f);
            float cx = (view.left + view.right) * 0.5f;
            D2D1_RECT_F clrBtn = D2D1::RectF(cx - bw * 0.5f, view.top + 144.0f, cx + bw * 0.5f, view.top + 176.0f);
            int ci = PushClippedHit(clrBtn, view, !qLower.empty() ? HitKind::SearchClearButton : HitKind::UninstFilterSelect, 0, -1);
            DrawButton(clrBtn, clrLbl, false, false, ci >= 0 && hoveredHit_ == ci, fmtBadge_);
        }
        y += 186.0f;
    }

    uninstContentH_ = (y + uninstScroll_) - startY;
    float viewH = view.bottom - view.top;
    if (uninstContentH_ > viewH) {
        float ratio = viewH / uninstContentH_;
        float thumbH = std::max(32.0f, viewH * ratio);
        float maxScroll = uninstContentH_ - viewH + 28.0f;
        float posRatio = maxScroll > 0.0f ? (uninstScroll_ / maxScroll) : 0.0f;
        float ty = view.top + (viewH - thumbH) * std::clamp(posRatio, 0.0f, 1.0f);
        FillRounded(D2D1::RectF(w - 10.0f, ty + 2.0f, w - 4.0f, ty + thumbH - 2.0f), 3.0f, palette_.scrollThumb);
    }
    rt_->PopAxisAlignedClip();
}

} // namespace sysclean::ui
