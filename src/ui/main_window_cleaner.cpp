#include "ui/main_window_internal.hpp"
#include "engine/history.hpp"

#include <shellapi.h>

#include <algorithm>

namespace sysclean::ui {

using namespace util;

// ---------- Search / Filter & Pruning Helpers ----------

bool MainWindow::RuleSelfMatchesSearch(const RuleResult& r, std::wstring_view qLower) const {
    if (qLower.empty()) return true;
    const auto& meta = GetCategoryMeta(r.category);
    return ContainsLower(r.name, qLower) ||
           ContainsLower(r.description, qLower) ||
           ContainsLower(meta.title, qLower) || ContainsLower(sysclean::i18n::Display(meta.title), qLower);
}

bool MainWindow::ItemMatchesSearch(const CleanItem& it, std::wstring_view qLower) const {
    if (qLower.empty()) return true;
    return ContainsLower(it.path, qLower) ||
           ContainsLower(it.valueName, qLower) ||
           ContainsLower(it.detail, qLower);
}

bool MainWindow::RuleVisibleInCurrentView(const RuleResult& r, std::wstring_view qLower) const {
    if(showSelected_ && !r.SelectedCount())return false;
    if (selectedCategory_ >= 0 && static_cast<int>(r.category) != selectedCategory_) return false;
    if (qLower.empty()) return true;
    if (RuleSelfMatchesSearch(r, qLower)) return true;
    for (const auto& it : r.items) {
        if ((!showSelected_ || it.selected) && ItemMatchesSearch(it, qLower)) return true;
    }
    return false;
}

std::vector<size_t> MainWindow::GetVisibleItemIndices(const RuleResult& r, std::wstring_view qLower) const {
    std::vector<size_t> indices;
    if (qLower.empty() || RuleSelfMatchesSearch(r, qLower)) {
        indices.reserve(r.items.size());
        for (size_t i = 0; i < r.items.size(); ++i) indices.push_back(i);
    } else {
        for (size_t i = 0; i < r.items.size(); ++i) {
            if (ItemMatchesSearch(r.items[i], qLower)) indices.push_back(i);
        }
    }
    if(showSelected_) std::erase_if(indices,[&](size_t i){return !r.items[i].selected;});
    return indices;
}

void MainWindow::EnsureCleanerViewCache() const {
    std::wstring qLower = ToLowerTrim(searchQuery_);
    if (!cleanerViewCache_.dirty &&
        cleanerViewCache_.qLower == qLower &&
        cleanerViewCache_.selectedCategory == selectedCategory_ &&
        cleanerViewCache_.showSelected == showSelected_ &&
        cleanerViewCache_.rules.size() == report_.rules.size()) {
        return;
    }
    cleanerViewCache_.dirty = false;
    cleanerViewCache_.qLower = qLower;
    cleanerViewCache_.selectedCategory = selectedCategory_;
    cleanerViewCache_.showSelected = showSelected_;
    cleanerViewCache_.rules.clear();
    cleanerViewCache_.rules.resize(report_.rules.size());
    constexpr int kCatCount = static_cast<int>(CategoryId::Count);
    for (int ci = 0; ci < kCatCount; ++ci) {
        cleanerViewCache_.catRules[ci].clear();
        cleanerViewCache_.catEligible[ci] = 0;
        cleanerViewCache_.catChecked[ci] = 0;
    }
    size_t totalSelected = 0;
    size_t visibleSelectedSum = 0;
    for (size_t ri = 0; ri < report_.rules.size(); ++ri) {
        const auto& r = report_.rules[ri];
        auto& rc = cleanerViewCache_.rules[ri];
        const size_t ruleSel = r.SelectedCount();
        totalSelected += ruleSel;

        rc.selfMatches = RuleSelfMatchesSearch(r, qLower);
        if (qLower.empty() || rc.selfMatches) {
            rc.visibleIndices.reserve(r.items.size());
            for (size_t i = 0; i < r.items.size(); ++i) {
                if (!showSelected_ || r.items[i].selected) {
                    rc.visibleIndices.push_back(i);
                }
            }
        } else {
            for (size_t i = 0; i < r.items.size(); ++i) {
                if ((!showSelected_ || r.items[i].selected) && ItemMatchesSearch(r.items[i], qLower)) {
                    rc.visibleIndices.push_back(i);
                }
            }
        }
        size_t visSel = 0;
        for (size_t idx : rc.visibleIndices) {
            if (r.items[idx].selected) ++visSel;
        }
        rc.visibleSelectedCount = visSel;

        const int ci = static_cast<int>(r.category);
        const bool inCat = (selectedCategory_ < 0 || ci == selectedCategory_);
        const bool hasMatch = qLower.empty() || rc.selfMatches || !rc.visibleIndices.empty();
        rc.visibleInView = inCat && (!showSelected_ || ruleSel > 0) && hasMatch;

        if (rc.visibleInView) {
            visibleSelectedSum += visSel;
            if (ci >= 0 && ci < kCatCount) {
                cleanerViewCache_.catRules[ci].push_back(ri);
                if (!r.lockedByPrivilege) {
                    cleanerViewCache_.catEligible[ci] += rc.visibleIndices.size();
                    cleanerViewCache_.catChecked[ci] += visSel;
                }
            }
        }
    }
    cleanerViewCache_.hiddenSelectedCount =
        totalSelected > visibleSelectedSum ? (totalSelected - visibleSelectedSum) : 0;
}

void MainWindow::PruneCleanedItems() {
    for (auto& r : report_.rules) {
        r.items.erase(
            std::remove_if(r.items.begin(), r.items.end(), [](const CleanItem& it) { return it.cleaned; }),
            r.items.end());
    }
    report_.rules.erase(
        std::remove_if(report_.rules.begin(), report_.rules.end(), [](const RuleResult& r) { return r.items.empty(); }),
        report_.rules.end());
    InvalidateCleanerViewCache();
}

void MainWindow::StartScan() {
    if(phase_==AppPhase::Scanning || phase_==AppPhase::Cleaning)return;
    JoinWorker();
    cancelFlag_.store(false);
    phase_ = AppPhase::Scanning;
    showSelected_=scanIncomplete_=false;selectedCategory_=-1;scrollOffset_=0;
    hasCleanSummary_ = false;
    searchQuery_.clear();
    InvalidateCleanerViewCache();
    for (int i = 0; i < static_cast<int>(CategoryId::Count); ++i) categoryCollapsed_[i] = false;
    {
        std::lock_guard<std::mutex> lk(progressMutex_);
        progress_ = {};
        progress_.phase = sysclean::i18n::Text(L"正在启动深度搜索");
        progress_.currentTarget = sysclean::i18n::Text(L"初始化引擎与软件指纹索引...");
        progress_.progress01 = 0.02;
        progress_.totalCount = static_cast<size_t>(CategoryId::Count);
    }
    SetTimer(hwnd_, kTimerAnim, 60, nullptr);
    InvalidateRect(hwnd_, nullptr, FALSE);

    worker_ = std::thread([this]() {
        Engine engine;
        pendingScan_ = engine.Scan(
            cancelFlag_, nullptr, {},
            [this](const ProgressEvent& ev) {
                std::lock_guard<std::mutex> lk(progressMutex_);
                progress_ = ev;
            });
        PostMessageW(hwnd_, WM_APP_SCAN_DONE, 0, 0);
    });
}

size_t MainWindow::HiddenSelectedCount() const {
    EnsureCleanerViewCache();
    return cleanerViewCache_.hiddenSelectedCount;
}

void MainWindow::StartClean() {
    size_t selCount = report_.TotalSelectedItems();
    if (selCount == 0 || phase_!=AppPhase::Ready) return;

    if(scanIncomplete_ || !report_.protectionError.empty())return;
    {
        using sysclean::i18n::Text;
        size_t files=0, registry=0, permanent=0, commands=0;
        for(const auto& rule:report_.rules) for(const auto& item:rule.items) if(item.selected) {
            switch(item.actionKind) {
                case ItemActionKind::DeleteRegistryKey:
                case ItemActionKind::DeleteRegistryValue: ++registry;break;
                case ItemActionKind::RunSystemCommand: ++commands;break;
                case ItemActionKind::EmptyRecycleBin: ++permanent;break;
                default: if(useRecycleBin_)++files;else ++permanent;break;
            }
        }
        std::wstring msg=Text(L"即将清理 ")+FormatCount(selCount)+Text(L" 项")+L" · "+
            FormatBytes(report_.TotalSelectedBytes())+L"\n\n";
        if(auto hidden=HiddenSelectedCount())msg+=Text(L"筛选外已选 ")+FormatCount(hidden)+L"\n";
        if(files)msg+=Text(L"移入回收站，不立即释放空间：")+FormatCount(files)+L"\n";
        if(permanent)msg+=Text(L"永久清理，无法撤销：")+FormatCount(permanent)+L"\n";
        if(registry)msg+=Text(L"导出 .reg 备份后删除注册表项：")+FormatCount(registry)+L"\n";
        if(commands)msg+=Text(L"执行系统维护命令：")+FormatCount(commands)+L"\n";
        msg+=L"\n"; msg+=Text(L"是否立即执行清理？");
        int ans = sysclean::i18n::LocalizedMessageBox(hwnd_, msg.c_str(), sysclean::i18n::Text(L"SysClean 清理确认"), MB_ICONQUESTION | MB_YESNO | MB_DEFBUTTON2);
        if (ans != IDYES) return;
    }

    JoinWorker();
    cancelFlag_.store(false);
    cleaningUseRecycleBin_ = useRecycleBin_;
    phase_ = AppPhase::Cleaning;
    {
        std::lock_guard<std::mutex> lk(progressMutex_);
        progress_ = {};
        progress_.phase = useRecycleBin_ ? sysclean::i18n::Text(L"正在移至回收站") : sysclean::i18n::Text(L"正在执行深度清理");
        progress_.currentTarget = sysclean::i18n::Text(L"准备安全备份与清理队列...");
        progress_.progress01 = 0.02;
        progress_.totalCount = selCount;
    }
    SetTimer(hwnd_, kTimerAnim, 60, nullptr);
    InvalidateRect(hwnd_, nullptr, FALSE);

    CleanOptions opts;
    opts.useRecycleBin = useRecycleBin_;
    opts.dryRun = false;
    opts.backupRegistry = true;
    opts.backupDirectory = Engine::DefaultBackupDirectory();

    pendingCleanedReport_ = report_;
    worker_ = std::thread([this, opts]() {
        Engine engine;
        pendingClean_ = engine.Clean(
            pendingCleanedReport_, opts, cancelFlag_, nullptr,
            [this](const ProgressEvent& ev) {
                std::lock_guard<std::mutex> lk(progressMutex_);
                progress_ = ev;
            });
        PostMessageW(hwnd_, WM_APP_CLEAN_DONE, 0, 0);
    });
}

void MainWindow::CancelOperation() {
    cancelFlag_.store(true);
}

void MainWindow::JoinWorker() {
    if (worker_.joinable()) {
        worker_.join();
    }
}

void MainWindow::RelaunchAsAdmin() {
    wchar_t exePath[MAX_PATH] = {};
    if (GetModuleFileNameW(nullptr, exePath, MAX_PATH) == 0) return;
    SHELLEXECUTEINFOW sei = {};
    sei.cbSize = sizeof(sei);
    sei.lpVerb = L"runas";
    sei.lpFile = exePath;
    sei.nShow = SW_SHOWNORMAL;
    if (ShellExecuteExW(&sei)) {
        PostMessageW(hwnd_, WM_CLOSE, 0, 0);
    }
}

void MainWindow::EmptyRecycleBinExplicit() {
    if (phase_ == AppPhase::Scanning || phase_ == AppPhase::Cleaning) {
        return;
    }
    if (useRecycleBin_) {
        statusText_ = sysclean::i18n::Text(L"已拒绝：回收站模式下禁止清空回收站，请先关闭“回收站”开关");
        sysclean::i18n::LocalizedMessageBox(
            hwnd_,
            sysclean::i18n::Text(L"当前已开启“回收站模式（回收站:开）”。\n\n为避免永久清除刚刚或此前回收的文件，系统已拒绝在回收站模式下执行“清空回收站”。\n如需清空回收站，请先将“回收站”切换为关闭状态。"),
            sysclean::i18n::Text(L"SysClean — 已拒绝清空回收站"),
            MB_ICONWARNING | MB_OK);
        InvalidateRect(hwnd_, nullptr, FALSE);
        return;
    }

    uint64_t binBytes = 0;
    uint64_t binItems = 0;
    QueryRecycleBinStats(binBytes, binItems);
    if (binBytes == 0 && binItems == 0) {
        statusText_ = sysclean::i18n::Text(L"系统回收站当前为空，无需清空");
        sysclean::i18n::LocalizedMessageBox(hwnd_, sysclean::i18n::Text(L"系统回收站当前为空，没有可清理的项目。"), sysclean::i18n::Text(L"SysClean — 清空回收站"), MB_ICONINFORMATION | MB_OK);
        InvalidateRect(hwnd_, nullptr, FALSE);
        return;
    }

    std::wstring confirm1 = sysclean::i18n::Text(L"即将永久清空所有固定磁盘的系统回收站。\n\n当前回收站内容：约 ") +
                            FormatBytes(binBytes) + L"（" + FormatCount(static_cast<size_t>(binItems)) +
                            sysclean::i18n::Text(L" 个项目）。\n\n是否继续进行二次确认？");
    if (sysclean::i18n::LocalizedMessageBox(hwnd_, confirm1.c_str(), sysclean::i18n::Text(L"SysClean — 清空回收站（确认 1/2）"),
                    MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES) {
        return;
    }

    std::wstring confirm2 = sysclean::i18n::Text(L"最终确认：清空后，回收站内的全部 ") +
                            FormatCount(static_cast<size_t>(binItems)) + sysclean::i18n::Text(L" 个项目（约 ") +
                            FormatBytes(binBytes) + sysclean::i18n::Text(L"）将被永久删除且无法恢复！\n\n确定立即清空吗？");
    if (sysclean::i18n::LocalizedMessageBox(hwnd_, confirm2.c_str(), sysclean::i18n::Text(L"SysClean — 清空回收站（最终确认 2/2）"),
                    MB_ICONEXCLAMATION | MB_YESNO | MB_DEFBUTTON2) != IDYES) {
        return;
    }

    uint64_t freedBytes = 0;
    std::wstring err;
    bool emptied=EmptyRecycleBinSafe(useRecycleBin_, freedBytes, err);
    RecordOperation(L"清空回收站",L"本地固定磁盘",emptied?L"完成":L"部分失败",emptied?binItems:0,freedBytes,0,err);
    if (emptied) {
        std::wstring sysRoot = GetSystemDriveRoot();
        ULARGE_INTEGER avail = {}, total = {};
        if (GetDiskFreeSpaceExW(sysRoot.c_str(), &avail, &total, nullptr)) {
            report_.driveFreeBytes = avail.QuadPart;
            report_.driveTotalBytes = total.QuadPart;
        }
        statusText_ = sysclean::i18n::Text(L"已清空系统回收站 · 释放约 ") + FormatBytes(freedBytes > 0 ? freedBytes : binBytes);
    } else {
        statusText_ = sysclean::i18n::Text(L"清空回收站失败: ") + err;
        sysclean::i18n::LocalizedMessageBox(hwnd_, statusText_.c_str(), sysclean::i18n::Text(L"SysClean — 清空回收站失败"), MB_ICONERROR | MB_OK);
    }
    InvalidateRect(hwnd_, nullptr, FALSE);
}

void MainWindow::OpenPathInExplorer(const std::wstring& path, bool selectFile) {
    if (selectFile && PathExistsRaw(path)) {
        std::wstring args = L"/select,\"" + path + L"\"";
        ShellExecuteW(hwnd_, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
    } else if (IsDirectoryRaw(path)) {
        ShellExecuteW(hwnd_, L"open", path.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }
}

} // namespace sysclean::ui
