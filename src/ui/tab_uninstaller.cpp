#include "ui/main_window.hpp"
#include "engine/win_utils.hpp"

#include <algorithm>
#include <cstdio>
#include <unordered_map>

namespace sysclean::ui {

using namespace util;

namespace {
constexpr UINT WM_APP_UNINST_SCAN_DONE = WM_APP + 108;
constexpr UINT WM_APP_UNINST_ACTION_DONE = WM_APP + 109;

const wchar_t* SourceBadgeText(AppSourceKind src, bool isMsi) {
    switch (src) {
        case AppSourceKind::Win32Msi: return isMsi ? L"MSI" : L"Win32";
        case AppSourceKind::MsixAppx: return L"MSIX";
        case AppSourceKind::CliPackage: return L"NPM CLI";
        case AppSourceKind::OrphanVersion: return L"历史旧版";
    }
    return L"应用";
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
    uninstStatus_ = L"正在扫描 Win32/MSI、MSIX 商店包、npm CLI 与多版本残留目录...";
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
    uninstStatus_ = (forceMode ? L"正在强力删除: " : L"正在执行官方卸载: ") + activeUninstApp_.displayName;
    InvalidateRect(hwnd_, nullptr, FALSE);

    InstalledAppInfo appCopy = activeUninstApp_;
    std::wstring backupDir = Engine::DefaultBackupDirectory();
    uninstWorker_ = std::thread([this, appCopy, forceMode, backupDir]() {
        if (forceMode) {
            pendingForceRes_ = ForceManualUninstallApp(appCopy, backupDir, uninstCancel_);
        } else {
            pendingOfficialRes_ = RunOfficialUninstall(appCopy, uninstCancel_);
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
    std::vector<InstalledAppInfo> olds(members.begin() + 1, members.end());
    uint64_t bytes = 0;
    for (const auto& o : olds) bytes += o.estimatedBytes;

    std::wstring msg = L"\u5c06\u4fdd\u7559\u6700\u65b0\u7248\u672c v" + members[0].displayVersion +
                       L"\uff0c\u5e76\u5f3a\u529b\u6e05\u7406\u5176\u4f59 " + std::to_wstring(olds.size()) +
                       L" \u4e2a\u5386\u53f2\u65e7\u7248\u672c\uff08\u9884\u8ba1\u91ca\u653e " + FormatBytes(bytes) +
                       L"\uff09\u3002\n\u5c06\u81ea\u52a8\u7ed3\u675f\u5360\u7528\u8fdb\u7a0b\u3001\u5907\u4efd .reg \u5e76\u5220\u9664\u8fd9\u4e9b\u7248\u672c\u3002\u662f\u5426\u7ee7\u7eed\uff1f";
    if (MessageBoxW(hwnd_, msg.c_str(), L"SysClean \u2014 \u6e05\u7406\u5386\u53f2\u65e7\u7248\u672c",
                    MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES) return;

    if (uninstWorker_.joinable()) uninstWorker_.join();
    activeUninstIsBatch_ = true;
    activeBatchApps_ = olds;
    pendingBatchRemovedIds_.clear();
    pendingBatchFreed_ = 0;
    uninstCancel_.store(false);
    uninstBusy_ = true;
    activeUninstApp_ = members[0];
    uninstStatus_ = L"\u6b63\u5728\u6e05\u7406 " + std::to_wstring(olds.size()) + L" \u4e2a\u5386\u53f2\u65e7\u7248\u672c: " + members[0].groupDisplayName;
    InvalidateRect(hwnd_, nullptr, FALSE);

    std::wstring backupDir = Engine::DefaultBackupDirectory();
    uninstWorker_ = std::thread([this, olds, backupDir]() {
        for (const auto& o : olds) {
            if (uninstCancel_.load()) break;
            ForceRemoveResult r = ForceManualUninstallApp(o, backupDir, uninstCancel_);
            if (r.succeeded) {
                pendingBatchRemovedIds_.push_back(o.uniqueId);
                pendingBatchFreed_ += r.bytesReclaimed;
            }
        }
        PostMessageW(hwnd_, WM_APP_UNINST_ACTION_DONE, 0, 0);
    });
}

void MainWindow::OnUninstScanDone() {
    if (uninstWorker_.joinable()) uninstWorker_.join();
    uninstScanning_ = false;
    uninstReport_ = std::move(pendingUninstReport_);
    ClampScroll();
    wchar_t buf[180] = {};
    swprintf(buf, 180, L"应用盘点完成 · 共 %zu 项 · 多版本并存系列 %zu 组 · 用时 %.2f 秒",
             uninstReport_.apps.size(), uninstReport_.multiVersionAppCount, uninstReport_.durationSeconds);
    uninstStatus_ = buf;
    InvalidateRect(hwnd_, nullptr, FALSE);
}

void MainWindow::OnUninstActionDone() {
    if (uninstWorker_.joinable()) uninstWorker_.join();
    uninstBusy_ = false;

    if (activeUninstIsBatch_) {
        activeUninstIsBatch_ = false;
        size_t removed = pendingBatchRemovedIds_.size();
        uninstReport_.apps.erase(
            std::remove_if(uninstReport_.apps.begin(), uninstReport_.apps.end(), [&](const InstalledAppInfo& x) {
                return std::find(pendingBatchRemovedIds_.begin(), pendingBatchRemovedIds_.end(), x.uniqueId) != pendingBatchRemovedIds_.end();
            }),
            uninstReport_.apps.end());
        RecomputeFamilyCounts(uninstReport_);
        ClampScroll();
        uninstStatus_ = L"\u5df2\u6e05\u7406 " + std::to_wstring(removed) + L"/" + std::to_wstring(activeBatchApps_.size()) +
                        L" \u4e2a\u5386\u53f2\u65e7\u7248\u672c\uff0c\u91ca\u653e\u7ea6 " + FormatBytes(pendingBatchFreed_) +
                        L"\uff08\u5df2\u5907\u4efd .reg\uff09";
        activeBatchApps_.clear();
        InvalidateRect(hwnd_, nullptr, FALSE);
        StartUninstallerScan();
        return;
    }

    if (!activeUninstWasForce_) {
        const auto& res = pendingOfficialRes_;
        if (!res.launched || res.stillPresent) {
            std::wstring msg = L"官方卸载未完成或已失效：\n" + res.message +
                               L"\n\n目标：" + activeUninstApp_.displayName +
                               (activeUninstApp_.displayVersion.empty() ? L"" : (L" v" + activeUninstApp_.displayVersion)) +
                               L"\n\n是否立即对该版本执行「强力手动删除」？\n（将自动结束占用进程、备份 .reg、强制删除目标目录与残留快捷方式）";
            if (MessageBoxW(hwnd_, msg.c_str(), L"SysClean — 转入强力手动删除",
                            MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON1) == IDYES) {
                auto it = std::find_if(uninstReport_.apps.begin(), uninstReport_.apps.end(),
                                       [&](const InstalledAppInfo& x) { return x.uniqueId == activeUninstApp_.uniqueId; });
                if (it != uninstReport_.apps.end()) {
                    StartUninstallerAction(static_cast<size_t>(it - uninstReport_.apps.begin()), true);
                    return;
                }
            }
            uninstStatus_ = res.message;
            InvalidateRect(hwnd_, nullptr, FALSE);
            return;
        }
        uninstStatus_ = L"官方卸载已完成: " + activeUninstApp_.displayName;
    } else {
        const auto& fr = pendingForceRes_;
        uninstStatus_ = fr.message + (fr.regBackupFile.empty() ? L"" : L"（已备份 .reg）");
        if (!fr.succeeded) {
            MessageBoxW(hwnd_, fr.message.c_str(), L"SysClean 强力删除提示", MB_ICONINFORMATION | MB_OK);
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
    }
    ClampScroll();

    // Only prompt for residue cleanup when the LAST version of a family is removed, and clean in-place (never switch tabs!)
    if (remainingSiblings == 0) {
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
                listPreview += L"\n• ... 等共 " + std::to_wstring(shown) + L" 项";
            }
            std::wstring q = L"已完成对「" + activeUninstApp_.displayName + L"」的卸载。\n\n"
                             L"检测到 " + std::to_wstring(residue.TotalDiscoveredItems()) +
                             L" 项残留配置目录（共 " + FormatBytes(residue.TotalDiscoveredBytes()) + L"）：" +
                             listPreview + L"\n\n是否直接在当前页一并清理这些残留目录？";
            if (MessageBoxW(hwnd_, q.c_str(), L"SysClean — 一并清理卸载残留", MB_ICONQUESTION | MB_YESNO) == IDYES) {
                for (auto& r : residue.rules) {
                    for (auto& ci : r.items) ci.selected = true;
                }
                CleanOptions opts;
                opts.useRecycleBin = useRecycleBin_;
                opts.dryRun = false;
                opts.backupRegistry = true;
                opts.backupDirectory = Engine::DefaultBackupDirectory();
                auto cr = Engine().Clean(residue, opts, uninstCancel_);
                uninstStatus_ = L"已完成卸载并一并清理残留：释放 " + FormatBytes(cr.bytesFreed) +
                                L"（成功 " + std::to_wstring(cr.itemsCleaned) + L" 项）";
            }
        }
    }

    InvalidateRect(hwnd_, nullptr, FALSE);
    StartUninstallerScan();
}

bool MainWindow::HandleUninstallerClick(const HitRect& hit) {
    switch (hit.kind) {
        case HitKind::UninstRefresh:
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
                std::wstring msg = L"即将启动官方卸载程序：\n" + app.displayName +
                                   (app.displayVersion.empty() ? L"" : (L" (v" + app.displayVersion + L")")) +
                                   L"\n\n若卸载器失效或卸载后仍有残留，SysClean 会提示您切换为「强力手动删除」。是否继续？";
                if (MessageBoxW(hwnd_, msg.c_str(), L"SysClean 标准卸载", MB_ICONQUESTION | MB_YESNO) == IDYES) {
                    StartUninstallerAction(static_cast<size_t>(hit.indexA), false);
                }
            }
            return true;
        case HitKind::UninstForceDelete:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(uninstReport_.apps.size())) {
                const auto& app = uninstReport_.apps[hit.indexA];
                std::wstring msg = L"⚠ 确认执行「强力手动删除」？\n\n"
                                   L"目标：" + app.displayName +
                                   (app.displayVersion.empty() ? L"" : (L" (v" + app.displayVersion + L")")) +
                                   L"\n路径：" + (app.installLocation.empty() ? app.packageId : app.installLocation) +
                                   L"\n\n将依次执行：\n"
                                   L"1. 结束该目录下的占用进程\n"
                                   L"2. 自动导出注册表 .reg 备份\n"
                                   L"3. 强制删除目标目录/文件与相关快捷方式\n"
                                   L"4. 清理卸载注册表键\n\n是否继续？";
                if (MessageBoxW(hwnd_, msg.c_str(), L"SysClean — 强力手动删除确认",
                                MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) == IDYES) {
                    StartUninstallerAction(static_cast<size_t>(hit.indexA), true);
                }
            }
            return true;
        default:
            return false;
    }
}

void MainWindow::DrawUninstallerHeader(float w, float centerLeft, float centerRight) {
    if (uninstScanning_ || uninstBusy_) {
        DrawTextLine(uninstScanning_ ? L"正在全量盘点多版本软件与残留..." : (L"正在处理: " + activeUninstApp_.displayName),
                     D2D1::RectF(centerLeft, 24.0f, centerRight, 48.0f), fmtTitle_, palette_.textPrimary);
        D2D1_RECT_F track = D2D1::RectF(centerLeft, 68.0f, centerRight, 76.0f);
        FillRounded(track, 4.0f, palette_.trackBg);
        FillRounded(D2D1::RectF(track.left, track.top, track.left + (track.right - track.left) * 0.55f, track.bottom), 4.0f, palette_.accent);
    } else {
        std::wstring hero = std::to_wstring(uninstReport_.apps.size()) + L" 应用 · " +
                            std::to_wstring(uninstReport_.multiVersionAppCount) + L" 组多版本";
        DrawTextLine(hero, D2D1::RectF(centerLeft, 18.0f, centerRight, 52.0f), fmtHero_, palette_.accent);
        DrawTextLine(L"覆盖 Win32/MSI、MSIX 商店/运行库、npm CLI 与旧版本残留 · 官方卸载失效可自动转强力删除",
                     D2D1::RectF(centerLeft, 55.0f, centerRight, 76.0f), fmtCaption_, palette_.textSecondary);
    }

    D2D1_RECT_F cta = D2D1::RectF(w - 22.0f - 192.0f, 22.0f, w - 22.0f, 62.0f);
    int idx = static_cast<int>(hits_.size());
    bool busy = uninstScanning_ || uninstBusy_;
    if (!busy) hits_.push_back({cta, HitKind::UninstRefresh, -1, -1});
    DrawButton(cta, busy ? L"正在处理..." : L"刷新应用列表", true, false, hoveredHit_ == idx, fmtCenterBtn_, busy);
}

void MainWindow::DrawUninstallerSidebar(float h) {
    D2D1_RECT_F sb = D2D1::RectF(0.0f, kHeaderHeight + 1.0f, kSidebarWidth, h - kStatusBarHeight);
    brush_->SetColor(palette_.sidebarBg.ToD2D());
    rt_->FillRectangle(sb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(kSidebarWidth, kHeaderHeight), D2D1::Point2F(kSidebarWidth, h - kStatusBarHeight), brush_, 1.0f);

    size_t cntAll = uninstReport_.apps.size();
    size_t cntMulti = 0, cntWin32 = 0, cntMsix = 0, cntCliOrph = 0;
    for (const auto& a : uninstReport_.apps) {
        if (a.siblingVersionCount >= 2) ++cntMulti;
        if (a.source == AppSourceKind::Win32Msi) ++cntWin32;
        else if (a.source == AppSourceKind::MsixAppx) ++cntMsix;
        else ++cntCliOrph;
    }

    struct FilterSpec { UninstFilter f; const wchar_t* title; size_t cnt; };
    const FilterSpec specs[5] = {
        {UninstFilter::All, L"全部应用与组件", cntAll},
        {UninstFilter::MultiVersion, L"多版本并存", cntMulti},
        {UninstFilter::Win32Msi, L"桌面软件 (Win32/MSI)", cntWin32},
        {UninstFilter::MsixAppx, L"商店与运行库 (MSIX)", cntMsix},
        {UninstFilter::CliOrphan, L"CLI 与旧版本残留", cntCliOrph}
    };

    float y = kHeaderHeight + 16.0f;
    for (int i = 0; i < 5; ++i) {
        D2D1_RECT_F card = D2D1::RectF(12.0f, y, kSidebarWidth - 12.0f, y + 48.0f);
        bool active = (uninstFilter_ == specs[i].f);
        int idx = static_cast<int>(hits_.size());
        hits_.push_back({card, HitKind::UninstFilterSelect, static_cast<int>(specs[i].f), -1});
        FillRounded(card, 8.0f, active ? palette_.cardActiveBg : (hoveredHit_ == idx ? palette_.cardHoverBg : palette_.cardBg));
        if (active) FillRounded(D2D1::RectF(card.left + 2, card.top + 10, card.left + 5.5f, card.bottom - 10), 2.0f, palette_.accent);
        DrawTextLine(specs[i].title, D2D1::RectF(card.left + 16, card.top, card.right - 56, card.bottom),
                     fmtBodyBold_, (i == 1 && cntMulti > 0) ? palette_.moderate : palette_.textPrimary);
        DrawTextLine(std::to_wstring(specs[i].cnt), D2D1::RectF(card.right - 56, card.top, card.right - 12, card.bottom),
                     fmtRightBody_, active ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
        y += 54.0f;
    }

    y += 14.0f;
    DrawTextLine(L"安全策略提示", D2D1::RectF(16.0f, y, kSidebarWidth - 16.0f, y + 20.0f), fmtBodyBold_, palette_.textSecondary);
    y += 22.0f;
    DrawTextLine(L"1. 优先调用官方卸载程序", D2D1::RectF(16.0f, y, kSidebarWidth - 16.0f, y + 18.0f), fmtCaption_, palette_.textMuted);
    y += 18.0f;
    DrawTextLine(L"2. 失效/残留时可转强力删除", D2D1::RectF(16.0f, y, kSidebarWidth - 16.0f, y + 18.0f), fmtCaption_, palette_.textMuted);
    y += 18.0f;
    DrawTextLine(L"3. 多版本共享配置默认保留", D2D1::RectF(16.0f, y, kSidebarWidth - 16.0f, y + 18.0f), fmtCaption_, palette_.textMuted);
}

void MainWindow::DrawUninstallerInspector(float w, float h) {
    float left = kSidebarWidth + 1.0f;
    float top = kHeaderHeight + 1.0f;
    float bottom = h - kStatusBarHeight;

    D2D1_RECT_F tb = D2D1::RectF(left, top, w, top + kToolbarHeight);
    brush_->SetColor(palette_.windowBg.ToD2D());
    rt_->FillRectangle(tb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(left, tb.bottom), D2D1::Point2F(w, tb.bottom), brush_, 1.0f);

    DrawTextLine(L"多版本应用卸载", D2D1::RectF(left + 18.0f, tb.top, left + 148.0f, tb.bottom), fmtTitle_, palette_.textPrimary);

    // Search box (shared focus/caret with Cleaner search)
    float searchLeft = left + 150.0f;
    float sortAreaW = 248.0f;
    float searchRight = std::min(searchLeft + 290.0f, w - sortAreaW - 14.0f);
    if (searchRight - searchLeft >= 110.0f) {
        D2D1_RECT_F sbox = D2D1::RectF(searchLeft, tb.top + 10.0f, searchRight, tb.bottom - 10.0f);
        hits_.push_back({sbox, HitKind::SearchBox, -1, -1});
        FillRounded(sbox, 7.0f, palette_.cardBg);
        StrokeRounded(sbox, 7.0f, searchFocused_ ? palette_.accent : palette_.borderStrong, searchFocused_ ? 1.5f : 1.0f);

        float mx = sbox.left + 14.0f;
        float my = (sbox.top + sbox.bottom) * 0.5f;
        brush_->SetColor(searchFocused_ ? palette_.accent.ToD2D() : palette_.textMuted.ToD2D());
        rt_->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(mx - 1.0f, my - 1.0f), 4.6f, 4.6f), brush_, 1.5f);
        rt_->DrawLine(D2D1::Point2F(mx + 2.4f, my + 2.4f), D2D1::Point2F(mx + 6.0f, my + 6.0f), brush_, 1.5f);

        float textRight = uninstSearchQuery_.empty() ? (sbox.right - 10.0f) : (sbox.right - 26.0f);
        D2D1_RECT_F textRect = D2D1::RectF(sbox.left + 26.0f, sbox.top, textRight, sbox.bottom);
        if (uninstSearchQuery_.empty()) {
            DrawTextLine(L"搜索应用 / 包名 / 版本，如 codex", textRect, fmtCaption_, palette_.textMuted);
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

    // Sort buttons
    D2D1_RECT_F sName = D2D1::RectF(w - 72.0f, tb.top + 12.0f, w - 18.0f, tb.bottom - 12.0f);
    D2D1_RECT_F sSize = D2D1::RectF(sName.left - 80.0f, tb.top + 12.0f, sName.left - 6.0f, tb.bottom - 12.0f);
    D2D1_RECT_F sMulti = D2D1::RectF(sSize.left - 86.0f, tb.top + 12.0f, sSize.left - 6.0f, tb.bottom - 12.0f);
    int iN = static_cast<int>(hits_.size()); hits_.push_back({sName, HitKind::UninstSortSelect, static_cast<int>(UninstSort::NameAsc), -1});
    int iS = static_cast<int>(hits_.size()); hits_.push_back({sSize, HitKind::UninstSortSelect, static_cast<int>(UninstSort::SizeDesc), -1});
    int iM = static_cast<int>(hits_.size()); hits_.push_back({sMulti, HitKind::UninstSortSelect, static_cast<int>(UninstSort::MultiThenSize), -1});
    DrawButton(sMulti, L"多版本优先", uninstSort_ == UninstSort::MultiThenSize, false, hoveredHit_ == iM, fmtBadge_);
    DrawButton(sSize, L"按大小", uninstSort_ == UninstSort::SizeDesc, false, hoveredHit_ == iS, fmtBadge_);
    DrawButton(sName, L"按名称", uninstSort_ == UninstSort::NameAsc, false, hoveredHit_ == iN, fmtBadge_);

    // Build visual groups (all versions of a matching family are always shown together)
    std::wstring qLower = ToLowerTrim(uninstSearchQuery_);
    struct VisualGroup {
        std::wstring key;
        std::wstring title;
        std::vector<size_t> idx;
        uint64_t total = 0;
    };
    std::vector<VisualGroup> groups;
    {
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
                keyToGroup[a.familyKey] = groups.size();
                VisualGroup g;
                g.key = a.familyKey;
                g.title = a.groupDisplayName.empty() ? a.displayName : a.groupDisplayName;
                groups.push_back(std::move(g));
                it = keyToGroup.find(a.familyKey);
            }
            groups[it->second].idx.push_back(i);
            groups[it->second].total += a.estimatedBytes;
        }
        for (auto& g : groups) {
            std::stable_sort(g.idx.begin(), g.idx.end(), [&](size_t x, size_t y) {
                const auto& ax = uninstReport_.apps[x];
                const auto& ay = uninstReport_.apps[y];
                int c = CompareVersionStrings(ax.displayVersion, ay.displayVersion);
                if (c != 0) return c > 0;
                return (ax.source == AppSourceKind::OrphanVersion) < (ay.source == AppSourceKind::OrphanVersion);
            });
        }
        std::sort(groups.begin(), groups.end(), [&](const VisualGroup& a, const VisualGroup& b) {
            if (uninstSort_ == UninstSort::NameAsc) return ToLower(a.title) < ToLower(b.title);
            if (uninstSort_ == UninstSort::MultiThenSize) {
                bool am = a.idx.size() >= 2, bm = b.idx.size() >= 2;
                if (am != bm) return am > bm;
            }
            return a.total > b.total;
        });
    }
    renderedGroupKeys_.clear();

    D2D1_RECT_F view = D2D1::RectF(left, tb.bottom, w, bottom);
    rt_->PushAxisAlignedClip(view, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    float padX = 20.0f;
    float cardW = (w - left) - padX * 2.0f - 8.0f;
    float startY = view.top + 14.0f;
    float y = startY - uninstScroll_;
    bool busy = uninstScanning_ || uninstBusy_;

    auto drawActionButtons = [&](const D2D1_RECT_F& row, size_t idx, const InstalledAppInfo& app) {
        D2D1_RECT_F bOff = D2D1::RectF(row.right - 166, row.top + (row.bottom - row.top) * 0.5f - 15, row.right - 92, row.top + (row.bottom - row.top) * 0.5f + 15);
        D2D1_RECT_F bFrc = D2D1::RectF(row.right - 84, bOff.top, row.right - 12, bOff.bottom);
        bool offDisabled = busy || (app.source == AppSourceKind::OrphanVersion && app.uninstallCommand.empty());
        int iOff = static_cast<int>(hits_.size());
        if (!offDisabled) hits_.push_back({bOff, HitKind::UninstOfficialRun, static_cast<int>(idx), -1});
        int iFrc = static_cast<int>(hits_.size());
        if (!busy) hits_.push_back({bFrc, HitKind::UninstForceDelete, static_cast<int>(idx), -1});
        DrawButton(bOff, L"标准卸载", false, false, hoveredHit_ == iOff, fmtBadge_, offDisabled);
        DrawButton(bFrc, L"强力删除", false, true, hoveredHit_ == iFrc, fmtBadge_, busy);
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
                DrawTextLine(title, D2D1::RectF(row.left + 14, row.top + 6, row.right - 340, row.top + 28), fmtBodyBold_, palette_.textPrimary);
                float px = row.right - 252.0f;
                DrawPillBadge(px, row.top + 17.0f, SourceBadgeText(app.source, app.isMsi), palette_.accent, palette_.accentSoft, false);
                if (app.uninstallerMissing) DrawPillBadge(px, row.top + 17.0f, L"卸载器失效", palette_.deep, palette_.deepSoft, false);
                std::wstring sub = (app.publisher.empty() ? L"未知厂商" : app.publisher) + L" · " +
                                   (app.installLocation.empty() ? app.packageId : app.installLocation);
                DrawTextLine(sub, D2D1::RectF(row.left + 14, row.top + 31, row.right - 252, row.top + 51), fmtMono_, palette_.textMuted);
                if (app.estimatedBytes > 0) {
                    DrawTextLine(FormatBytes(app.estimatedBytes), D2D1::RectF(row.right - 256, row.top + 30, row.right - 172, row.top + 52),
                                 fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                }
                drawActionButtons(row, idx, app);
            }
            y += 66.0f;
            continue;
        }

        // Multi-version group card
        bool collapsed = std::find(uninstCollapsedFamilies_.begin(), uninstCollapsedFamilies_.end(), g.key) != uninstCollapsedFamilies_.end();
        const float kHdrH = 54.0f, kSubH = 52.0f;
        float cardH = kHdrH + (collapsed ? 0.0f : (g.idx.size() * kSubH + 8.0f));
        D2D1_RECT_F card = D2D1::RectF(left + padX, y, left + padX + cardW, y + cardH);
        if (card.bottom >= view.top - 16.0f && card.top <= view.bottom + 16.0f) {
            FillRounded(card, 10.0f, palette_.cardBg);
            StrokeRounded(card, 10.0f, palette_.moderate, 1.2f);
            FillRounded(D2D1::RectF(card.left + 1.0f, card.top + 10.0f, card.left + 5.0f, card.bottom - 10.0f), 2.0f, palette_.moderate);

            const auto& newest = uninstReport_.apps[g.idx[0]];
            bool allOldOrphan = true;
            for (size_t k = 1; k < g.idx.size(); ++k) {
                if (uninstReport_.apps[g.idx[k]].source != AppSourceKind::OrphanVersion) { allOldOrphan = false; break; }
            }

            D2D1_RECT_F hdr = D2D1::RectF(card.left, card.top, card.right, card.top + kHdrH);
            int groupSlot = static_cast<int>(renderedGroupKeys_.size());
            renderedGroupKeys_.push_back(g.key);
            int iHdr = static_cast<int>(hits_.size());
            hits_.push_back({hdr, HitKind::UninstToggleGroup, groupSlot, -1});
            if (hoveredHit_ == iHdr) FillRounded(hdr, 10.0f, palette_.cardHoverBg);

            DrawTextLine(collapsed ? L"▸" : L"▾", D2D1::RectF(card.left + 12, hdr.top, card.left + 30, hdr.bottom),
                         fmtCenterBtn_, palette_.moderate, DWRITE_TEXT_ALIGNMENT_CENTER);
            DrawTextLine(g.title, D2D1::RectF(card.left + 36, hdr.top + 6, hdr.right - 300, hdr.top + 29), fmtBodyBold_, palette_.textPrimary);
            std::wstring subt = L"本机并存 " + std::to_wstring(g.idx.size()) + L" 个版本 · 最新 v" + newest.displayVersion +
                                L" · 共占用 " + FormatBytes(g.total);
            DrawTextLine(subt, D2D1::RectF(card.left + 36, hdr.top + 29, hdr.right - 300, hdr.top + 49), fmtCaption_, palette_.textSecondary);

            float hpx = hdr.right - 16.0f;
            if (allOldOrphan && !busy) {
                D2D1_RECT_F bb = D2D1::RectF(hdr.right - 150, hdr.top + 12, hdr.right - 14, hdr.bottom - 12);
                int iB = static_cast<int>(hits_.size());
                hits_.push_back({bb, HitKind::UninstBatchCleanOld, groupSlot, -1});
                std::wstring lbl = L"清理 " + std::to_wstring(g.idx.size() - 1) + L" 个旧版";
                DrawButton(bb, lbl.c_str(), true, true, hoveredHit_ == iB, fmtBadge_);
                hpx = bb.left - 10.0f;
            }
            std::wstring pill = L"并存 " + std::to_wstring(g.idx.size()) + L" 个版本";
            DrawPillBadge(hpx, hdr.top + 27.0f, pill.c_str(), palette_.moderate, palette_.moderateSoft, false);

            if (!collapsed) {
                brush_->SetColor(palette_.divider.ToD2D());
                rt_->DrawLine(D2D1::Point2F(card.left + 14, hdr.bottom), D2D1::Point2F(card.right - 14, hdr.bottom), brush_, 1.0f);
                float sy = hdr.bottom + 4.0f;
                for (size_t k = 0; k < g.idx.size(); ++k) {
                    size_t idx = g.idx[k];
                    const auto& app = uninstReport_.apps[idx];
                    D2D1_RECT_F row = D2D1::RectF(card.left + 16, sy, card.right - 8, sy + kSubH - 4.0f);
                    FillRounded(row, 7.0f, palette_.itemRowBg);

                    std::wstring vt = L"v" + (app.displayVersion.empty() ? std::wstring(L"?") : app.displayVersion);
                    if (app.displayName != g.title && app.source != AppSourceKind::OrphanVersion &&
                        ToLower(app.displayName).find(ToLower(g.title)) == std::wstring::npos) {
                        vt += L"  (" + app.displayName + L")";
                    }
                    DrawTextLine(vt, D2D1::RectF(row.left + 12, row.top + 4, std::max(row.left + 150.0f, row.right - 560.0f), row.top + 24),
                                 fmtBodyBold_, palette_.textPrimary);

                    float px = row.right - 264.0f;
                    if (k == 0) DrawPillBadge(px, row.top + 14.0f, L"最新当前版", palette_.safe, palette_.safeSoft, false);
                    else DrawPillBadge(px, row.top + 14.0f, L"历史旧版本", palette_.moderate, palette_.moderateSoft, false);
                    DrawPillBadge(px, row.top + 14.0f, SourceBadgeText(app.source, app.isMsi), palette_.accent, palette_.accentSoft, false);
                    if (app.uninstallerMissing) DrawPillBadge(px, row.top + 14.0f, L"卸载器失效", palette_.deep, palette_.deepSoft, false);

                    DrawTextLine(app.installLocation.empty() ? app.packageId : app.installLocation,
                                 D2D1::RectF(row.left + 12, row.top + 25, row.right - 264, row.bottom - 2), fmtMono_, palette_.textMuted);
                    if (app.estimatedBytes > 0) {
                        DrawTextLine(FormatBytes(app.estimatedBytes), D2D1::RectF(row.right - 262, row.top + 20, row.right - 172, row.bottom),
                                     fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                    }
                    drawActionButtons(row, idx, app);
                    sy += kSubH;
                }
            }
        }
        y += cardH + 12.0f;
    }

    if (groups.empty() && !uninstScanning_) {
        std::wstring empty = !qLower.empty() ? (L"未找到匹配 \"" + uninstSearchQuery_ + L"\" 的应用或版本") : L"当前筛选条件下暂无条目";
        DrawTextLine(empty, D2D1::RectF(view.left + 20, view.top + 110, view.right - 20, view.top + 146),
                     fmtTitle_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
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
