#include "ui/main_window.hpp"
#include "engine/win_utils.hpp"

#include <shobjidl.h>
#include <algorithm>
#include <cstdio>

namespace sysclean::ui {

using namespace util;

namespace {
constexpr UINT WM_APP_STARTUP_DONE = WM_APP + 105;
}

void MainWindow::EnsureStartupInitialized() {
    if (startupInitialized_) return;
    startupInitialized_ = true;
    StartStartupScan();
}

void MainWindow::StartStartupScan() {
    if (startupScanning_) return;
    if (startupWorker_.joinable()) startupWorker_.join();
    startupCancel_.store(false);
    startupScanning_ = true;
    startupStatus_ = L"正在扫描四大自启渠道、右键菜单、PATH、防火墙规则与已安装软件...";
    InvalidateRect(hwnd_, nullptr, FALSE);

    startupWorker_ = std::thread([this]() {
        pendingStartup_ = ScanStartupAndComponents(startupCancel_);
        PostMessageW(hwnd_, WM_APP_STARTUP_DONE, 0, 0);
    });
}

void MainWindow::PickFileForLockCheck() {
    IFileOpenDialog* pfd = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER,
                                   IID_IFileOpenDialog, reinterpret_cast<void**>(&pfd))) && pfd) {
        pfd->SetTitle(L"选择要检测占用进程的文件");
        if (SUCCEEDED(pfd->Show(hwnd_))) {
            IShellItem* psi = nullptr;
            if (SUCCEEDED(pfd->GetResult(&psi)) && psi) {
                PWSTR rawPath = nullptr;
                if (SUCCEEDED(psi->GetDisplayName(SIGDN_FILESYSPATH, &rawPath)) && rawPath) {
                    lockedInspectTarget_ = rawPath;
                    CoTaskMemFree(rawPath);
                    std::wstring err;
                    lockedProcs_ = InspectLockingProcesses(lockedInspectTarget_, err);
                    startupSub_ = StartupSubMode::Uninstaller;
                    startupScroll_ = 0.0f;
                    if (!err.empty()) startupStatus_ = err;
                    else if (lockedProcs_.empty()) startupStatus_ = L"未检测到占用进程: " + GetFileName(lockedInspectTarget_);
                    else startupStatus_ = L"检测到 " + std::to_wstring(lockedProcs_.size()) + L" 个占用进程";
                    InvalidateRect(hwnd_, nullptr, FALSE);
                }
                psi->Release();
            }
        }
        pfd->Release();
    }
}

bool MainWindow::HandleStartupClick(const HitRect& hit) {
    switch (hit.kind) {
        case HitKind::StartupRefresh:
            StartStartupScan();
            return true;
        case HitKind::StartupSubTab:
            startupSub_ = static_cast<StartupSubMode>(hit.indexA);
            startupScroll_ = 0.0f;
            InvalidateRect(hwnd_, nullptr, FALSE);
            return true;
        case HitKind::StartupToggleItem:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(startupReport_.startupItems.size())) {
                auto& it = startupReport_.startupItems[hit.indexA];
                std::wstring err;
                if (SetStartupItemEnabled(it, !it.enabled, err)) {
                    startupStatus_ = (it.enabled ? L"已启用启动项: " : L"已禁用启动项: ") + it.name;
                } else {
                    startupStatus_ = err;
                }
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return true;
        case HitKind::DoctorToggleItem:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(startupReport_.doctorItems.size())) {
                startupReport_.doctorItems[hit.indexA].selected = !startupReport_.doctorItems[hit.indexA].selected;
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return true;
        case HitKind::DoctorToggleCtxMenu:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(startupReport_.doctorItems.size())) {
                auto& it = startupReport_.doctorItems[hit.indexA];
                std::wstring err;
                if (ToggleContextMenuHandler(it, it.isDisabled, err)) {
                    startupStatus_ = (it.isDisabled ? L"已禁用右键项: " : L"已启用右键项: ") + it.title;
                } else {
                    startupStatus_ = err;
                }
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return true;
        case HitKind::DoctorFixSelected: {
            std::wstring backupFile, err;
            size_t fixed = 0;
            if (FixRegistryDoctorItems(startupReport_.doctorItems, Engine::DefaultBackupDirectory(), backupFile, fixed, err)) {
                startupStatus_ = L"已修复 " + std::to_wstring(fixed) + L" 项注册表异常" +
                                 (backupFile.empty() ? L"" : L"（已备份 .reg）");
            } else {
                startupStatus_ = L"修复失败: " + err;
            }
            InvalidateRect(hwnd_, nullptr, FALSE);
            return true;
        }
        case HitKind::AppUninstallRun:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(startupReport_.installedApps.size())) {
                const auto& app = startupReport_.installedApps[hit.indexA];
                std::wstring msg = L"即将启动官方卸载程序：\n" + app.displayName + L"\n\n卸载完成后可继续扫描该软件残留目录。是否继续？";
                if (MessageBoxW(hwnd_, msg.c_str(), L"SysClean 强力卸载", MB_ICONQUESTION | MB_YESNO) == IDYES) {
                    std::wstring err;
                    LaunchAppUninstallerAndWait(app, startupCancel_, err);
                    if (!err.empty()) {
                        startupStatus_ = err;
                    } else {
                        auto residue = ScanLeftoversForApp(app, startupCancel_);
                        if (!residue.rules.empty()) {
                            report_ = std::move(residue);
                            phase_ = AppPhase::Ready;
                            activeTab_ = AppTab::Cleaner;
                            statusText_ = L"已自动扫描到「" + app.displayName + L"」卸载残留，请勾选清理";
                        } else {
                            startupStatus_ = L"未检测到「" + app.displayName + L"」的明显残留目录";
                        }
                    }
                    InvalidateRect(hwnd_, nullptr, FALSE);
                }
            }
            return true;
        case HitKind::LockInspectPick:
            PickFileForLockCheck();
            return true;
        case HitKind::LockKillPid:
            if (hit.indexA > 0) {
                std::wstring err;
                if (TerminateLockingProcess(static_cast<uint32_t>(hit.indexA), err)) {
                    startupStatus_ = L"已结束占用进程 PID " + std::to_wstring(hit.indexA);
                    if (!lockedInspectTarget_.empty()) {
                        std::wstring e2;
                        lockedProcs_ = InspectLockingProcesses(lockedInspectTarget_, e2);
                    }
                } else {
                    startupStatus_ = err;
                }
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return true;
        default:
            return false;
    }
}

void MainWindow::DrawStartupHeader(float w, float centerLeft, float centerRight) {
    if (startupScanning_) {
        DrawTextLine(L"正在扫描启动项、右键菜单与组件...", D2D1::RectF(centerLeft, 24.0f, centerRight, 48.0f), fmtTitle_, palette_.textPrimary);
        D2D1_RECT_F track = D2D1::RectF(centerLeft, 68.0f, centerRight, 76.0f);
        FillRounded(track, 4.0f, palette_.trackBg);
        FillRounded(D2D1::RectF(track.left, track.top, track.left + (track.right - track.left) * 0.6f, track.bottom), 4.0f, palette_.accent);
    } else {
        std::wstring hero = std::to_wstring(startupReport_.startupItems.size()) + L" 自启 · " +
                            std::to_wstring(startupReport_.doctorItems.size()) + L" 异常";
        DrawTextLine(hero, D2D1::RectF(centerLeft, 18.0f, centerRight, 52.0f), fmtHero_, palette_.accent);
        std::wstring sub = L"与任务管理器 StartupApproved 实时同步 · 含计划任务、第三方服务、右键菜单、PATH 与占用解锁";
        DrawTextLine(sub, D2D1::RectF(centerLeft, 55.0f, centerRight, 76.0f), fmtCaption_, palette_.textSecondary);
    }

    D2D1_RECT_F cta = D2D1::RectF(w - 22.0f - 192.0f, 22.0f, w - 22.0f, 62.0f);
    int idx = static_cast<int>(hits_.size());
    hits_.push_back({cta, HitKind::StartupRefresh, -1, -1});
    DrawButton(cta, startupScanning_ ? L"正在扫描..." : L"重新扫描组件", true, false, hoveredHit_ == idx, fmtCenterBtn_, startupScanning_);
}

void MainWindow::DrawStartupSidebar(float h) {
    D2D1_RECT_F sb = D2D1::RectF(0.0f, kHeaderHeight + 1.0f, kSidebarWidth, h - kStatusBarHeight);
    brush_->SetColor(palette_.sidebarBg.ToD2D());
    rt_->FillRectangle(sb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(kSidebarWidth, kHeaderHeight), D2D1::Point2F(kSidebarWidth, h - kStatusBarHeight), brush_, 1.0f);

    float y = kHeaderHeight + 16.0f;
    struct SubSpec { StartupSubMode m; const wchar_t* title; size_t cnt; };
    const SubSpec specs[3] = {
        {StartupSubMode::Autoruns, L"四大自启渠道", startupReport_.startupItems.size()},
        {StartupSubMode::RegistryDoctor, L"右键与注册表排障", startupReport_.doctorItems.size()},
        {StartupSubMode::Uninstaller, L"强力卸载与占用解锁", startupReport_.installedApps.size()}
    };
    for (int i = 0; i < 3; ++i) {
        D2D1_RECT_F card = D2D1::RectF(12.0f, y, kSidebarWidth - 12.0f, y + 54.0f);
        bool active = (startupSub_ == specs[i].m);
        int idx = static_cast<int>(hits_.size());
        hits_.push_back({card, HitKind::StartupSubTab, static_cast<int>(specs[i].m), -1});
        FillRounded(card, 8.0f, active ? palette_.cardActiveBg : (hoveredHit_ == idx ? palette_.cardHoverBg : palette_.cardBg));
        if (active) FillRounded(D2D1::RectF(card.left + 2, card.top + 10, card.left + 5.5f, card.bottom - 10), 2.0f, palette_.accent);
        DrawTextLine(specs[i].title, D2D1::RectF(card.left + 16, card.top + 8, card.right - 56, card.top + 30), fmtBodyBold_, palette_.textPrimary);
        DrawTextLine(std::to_wstring(specs[i].cnt) + L" 项", D2D1::RectF(card.right - 64, card.top, card.right - 12, card.bottom),
                     fmtRightBody_, active ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
        y += 62.0f;
    }

    y += 12.0f;
    D2D1_RECT_F lockBtn = D2D1::RectF(16.0f, y, kSidebarWidth - 16.0f, y + 36.0f);
    int lIdx = static_cast<int>(hits_.size());
    hits_.push_back({lockBtn, HitKind::LockInspectPick, -1, -1});
    DrawButton(lockBtn, L"检测文件占用解锁...", false, false, hoveredHit_ == lIdx, fmtBodyBold_);
}

void MainWindow::DrawStartupInspector(float w, float h) {
    float left = kSidebarWidth + 1.0f;
    float top = kHeaderHeight + 1.0f;
    float bottom = h - kStatusBarHeight;

    D2D1_RECT_F tb = D2D1::RectF(left, top, w, top + kToolbarHeight);
    brush_->SetColor(palette_.windowBg.ToD2D());
    rt_->FillRectangle(tb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(left, tb.bottom), D2D1::Point2F(w, tb.bottom), brush_, 1.0f);

    const wchar_t* title = (startupSub_ == StartupSubMode::Autoruns) ? L"启动项管理（Run / 启动目录 / 计划任务 / 服务）" :
                           (startupSub_ == StartupSubMode::RegistryDoctor) ? L"右键菜单与注册表排障（PATH / 防火墙 / 文件关联）" :
                           L"已安装软件卸载与占用进程解锁";
    DrawTextLine(title, D2D1::RectF(left + 20.0f, tb.top, w - 180.0f, tb.bottom), fmtTitle_, palette_.textPrimary);

    if (startupSub_ == StartupSubMode::RegistryDoctor) {
        size_t selCnt = 0;
        for (const auto& d : startupReport_.doctorItems) if (d.selected) ++selCnt;
        D2D1_RECT_F fixBtn = D2D1::RectF(w - 154.0f, tb.top + 11.0f, w - 18.0f, tb.bottom - 11.0f);
        int fIdx = static_cast<int>(hits_.size());
        if (selCnt > 0) hits_.push_back({fixBtn, HitKind::DoctorFixSelected, -1, -1});
        DrawButton(fixBtn, (L"修复选中 (" + std::to_wstring(selCnt) + L")").c_str(), true, false, hoveredHit_ == fIdx, fmtBadge_, selCnt == 0);
    }

    D2D1_RECT_F view = D2D1::RectF(left, tb.bottom, w, bottom);
    rt_->PushAxisAlignedClip(view, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    float padX = 20.0f;
    float cardW = (w - left) - padX * 2.0f - 8.0f;
    float startY = view.top + 14.0f;
    float y = startY - startupScroll_;

    if (startupSub_ == StartupSubMode::Autoruns) {
        const wchar_t* chLabels[4] = {L"注册表 Run", L"启动目录", L"计划任务", L"第三方服务"};
        for (size_t i = 0; i < startupReport_.startupItems.size(); ++i) {
            const auto& it = startupReport_.startupItems[i];
            D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 54.0f);
            if (row.bottom >= view.top - 16 && row.top <= view.bottom + 16) {
                FillRounded(row, 8.0f, palette_.cardBg);
                StrokeRounded(row, 8.0f, palette_.border, 1.0f);
                DrawTextLine(it.name, D2D1::RectF(row.left + 14, row.top + 6, row.right - 220, row.top + 27), fmtBodyBold_, palette_.textPrimary);
                float px = row.right - 110.0f;
                DrawPillBadge(px, row.top + 18.0f, chLabels[static_cast<int>(it.channel)], palette_.accent, palette_.accentSoft, false);
                if (it.fileMissing) DrawPillBadge(px, row.top + 18.0f, L"目标缺失", palette_.deep, palette_.deepSoft, false);
                DrawTextLine(it.command, D2D1::RectF(row.left + 14, row.top + 28, row.right - 112, row.top + 46), fmtMono_, palette_.textMuted);

                D2D1_RECT_F tg = D2D1::RectF(row.right - 92, row.top + 14, row.right - 14, row.bottom - 14);
                int ti = static_cast<int>(hits_.size());
                hits_.push_back({tg, HitKind::StartupToggleItem, static_cast<int>(i), -1});
                DrawButton(tg, it.enabled ? L"已启用" : L"已禁用", it.enabled, false, hoveredHit_ == ti, fmtBadge_);
            }
            y += 60.0f;
        }
    } else if (startupSub_ == StartupSubMode::RegistryDoctor) {
        for (size_t i = 0; i < startupReport_.doctorItems.size(); ++i) {
            const auto& it = startupReport_.doctorItems[i];
            D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 54.0f);
            if (row.bottom >= view.top - 16 && row.top <= view.bottom + 16) {
                FillRounded(row, 8.0f, palette_.cardBg);
                StrokeRounded(row, 8.0f, palette_.border, 1.0f);
                D2D1_RECT_F cb = D2D1::RectF(row.left + 12, row.top + 18, row.left + 30, row.top + 36);
                int ci = static_cast<int>(hits_.size());
                hits_.push_back({cb, HitKind::DoctorToggleItem, static_cast<int>(i), -1});
                DrawCheckbox(cb, it.selected ? 2 : 0, false, hoveredHit_ == ci);

                DrawTextLine(it.title, D2D1::RectF(row.left + 42, row.top + 6, row.right - 130, row.top + 27), fmtBodyBold_, palette_.textPrimary);
                DrawTextLine(it.targetDetail, D2D1::RectF(row.left + 42, row.top + 28, row.right - 130, row.top + 46), fmtCaption_, palette_.textMuted);

                if (it.kind == DoctorItemKind::ContextMenuHandler) {
                    D2D1_RECT_F tg = D2D1::RectF(row.right - 92, row.top + 14, row.right - 14, row.bottom - 14);
                    int ti = static_cast<int>(hits_.size());
                    hits_.push_back({tg, HitKind::DoctorToggleCtxMenu, static_cast<int>(i), -1});
                    DrawButton(tg, it.isDisabled ? L"已禁用" : L"禁用项", !it.isDisabled, false, hoveredHit_ == ti, fmtBadge_);
                }
            }
            y += 60.0f;
        }
    } else {
        if (!lockedProcs_.empty()) {
            DrawTextLine(L"占用进程检测结果: " + lockedInspectTarget_, D2D1::RectF(left + padX, y, left + padX + cardW, y + 24), fmtBodyBold_, palette_.moderate);
            y += 28.0f;
            for (const auto& lp : lockedProcs_) {
                D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 48.0f);
                FillRounded(row, 8.0f, palette_.moderateSoft);
                StrokeRounded(row, 8.0f, palette_.moderate, 1.0f);
                DrawTextLine(lp.appName + L" (PID " + std::to_wstring(lp.pid) + L")",
                             D2D1::RectF(row.left + 14, row.top + 6, row.right - 110, row.top + 24), fmtBodyBold_, palette_.textPrimary);
                DrawTextLine(lp.imagePath, D2D1::RectF(row.left + 14, row.top + 24, row.right - 110, row.top + 42), fmtMono_, palette_.textMuted);
                D2D1_RECT_F kb = D2D1::RectF(row.right - 92, row.top + 11, row.right - 14, row.bottom - 11);
                int ki = static_cast<int>(hits_.size());
                if (lp.canTerminate) hits_.push_back({kb, HitKind::LockKillPid, static_cast<int>(lp.pid), -1});
                DrawButton(kb, lp.canTerminate ? L"结束进程" : L"系统保护", false, lp.canTerminate, hoveredHit_ == ki, fmtBadge_, !lp.canTerminate);
                y += 54.0f;
            }
            y += 10.0f;
        }

        size_t maxApps = std::min<size_t>(startupReport_.installedApps.size(), 120);
        for (size_t i = 0; i < maxApps; ++i) {
            const auto& app = startupReport_.installedApps[i];
            D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 52.0f);
            if (row.bottom >= view.top - 16 && row.top <= view.bottom + 16) {
                FillRounded(row, 8.0f, palette_.cardBg);
                StrokeRounded(row, 8.0f, palette_.border, 1.0f);
                DrawTextLine(app.displayName, D2D1::RectF(row.left + 14, row.top + 6, row.right - 220, row.top + 26), fmtBodyBold_, palette_.textPrimary);
                std::wstring meta = (app.publisher.empty() ? L"未知厂商" : app.publisher) +
                                    (app.displayVersion.empty() ? L"" : (L" · v" + app.displayVersion));
                DrawTextLine(meta, D2D1::RectF(row.left + 14, row.top + 27, row.right - 220, row.top + 45), fmtCaption_, palette_.textMuted);
                if (app.estimatedBytes > 0) {
                    DrawTextLine(FormatBytes(app.estimatedBytes), D2D1::RectF(row.right - 210, row.top, row.right - 108, row.bottom),
                                 fmtRightBody_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                }
                D2D1_RECT_F ub = D2D1::RectF(row.right - 98, row.top + 12, row.right - 14, row.bottom - 12);
                int ui = static_cast<int>(hits_.size());
                hits_.push_back({ub, HitKind::AppUninstallRun, static_cast<int>(i), -1});
                DrawButton(ub, L"卸载并扫残留", false, false, hoveredHit_ == ui, fmtBadge_);
            }
            y += 58.0f;
        }
    }

    startupContentH_ = (y + startupScroll_) - startY;
    rt_->PopAxisAlignedClip();
}

} // namespace sysclean::ui
