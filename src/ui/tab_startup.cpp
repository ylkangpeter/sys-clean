#include "ui/i18n.hpp"
#include "engine/history.hpp"
#include "engine/policy.hpp"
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
    startupStatus_ = sysclean::i18n::Text(L"正在扫描四大自启渠道、右键菜单、PATH、防火墙规则与已安装软件...");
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
        pfd->SetTitle(sysclean::i18n::Text(L"选择要检测占用进程的文件"));
        if (SUCCEEDED(pfd->Show(hwnd_))) {
            IShellItem* psi = nullptr;
            if (SUCCEEDED(pfd->GetResult(&psi)) && psi) {
                PWSTR rawPath = nullptr;
                if (SUCCEEDED(psi->GetDisplayName(SIGDN_FILESYSPATH, &rawPath)) && rawPath) {
                    lockedInspectTarget_ = rawPath;
                    CoTaskMemFree(rawPath);
                    std::wstring err;
                    lockedProcs_ = InspectLockingProcesses(lockedInspectTarget_, err);
                    startupSub_ = StartupSubMode::FileUnlocker;
                    startupScroll_ = 0.0f;
                    if (!err.empty()) startupStatus_ = err;
                    else if (lockedProcs_.empty()) startupStatus_ = sysclean::i18n::Text(L"未检测到占用进程: ") + GetFileName(lockedInspectTarget_);
                    else startupStatus_ = sysclean::i18n::Text(L"检测到 ") + std::to_wstring(lockedProcs_.size()) + sysclean::i18n::Text(L" 个占用进程");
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
                bool wantEnable = !it.enabled;
                std::wstring err;
                if (SetStartupItemEnabled(it, wantEnable, err, false)) {
                    startupStatus_ = (it.enabled ? sysclean::i18n::Text(L"已启用启动项: ") : sysclean::i18n::Text(L"已禁用启动项: ")) + it.name;
                } else if (it.channel == StartupChannel::ThirdPartyService && it.hasDenyConfigDacl && !it.isPplProtected) {
                    std::wstring msg = sysclean::i18n::Text(L"服务「") + it.name + sysclean::i18n::Text(L"」虽然您已是管理员，但厂商在服务 DACL 中设置了\n"
                                       L"“Everyone 拒绝修改配置 (Deny SERVICE_CHANGE_CONFIG)”防修改锁。\n\n"
                                       L"是否授权 SysClean 调用 SetServiceObjectSecurity (WRITE_DAC)\n"
                                       L"移除该自保护拒绝项并切换启动类型？");
                    if (sysclean::i18n::LocalizedMessageBox(hwnd_, msg.c_str(), sysclean::i18n::Text(L"SysClean — 移除服务防修改 DACL 锁"),
                                    MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) == IDYES) {
                        if (SetStartupItemEnabled(it, wantEnable, err, true)) {
                            startupStatus_ = (it.enabled ? sysclean::i18n::Text(L"已解锁并启用服务: ") : sysclean::i18n::Text(L"已解锁并禁用服务: ")) + it.name;
                        } else {
                            startupStatus_ = err;
                        }
                    } else {
                        startupStatus_ = sysclean::i18n::Text(L"已取消修改服务 DACL: ") + it.name;
                    }
                } else {
                    startupStatus_ = err;
                }
                RecordOperation(L"启动项",it.name,it.enabled==wantEnable?L"成功":L"未完成",1,0,0,startupStatus_);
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
                    startupStatus_ = (it.isDisabled ? sysclean::i18n::Text(L"已禁用右键项: ") : sysclean::i18n::Text(L"已启用右键项: ")) + it.title;
                } else {
                    startupStatus_ = err;
                }
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return true;
        case HitKind::DoctorFixSelected: {
            std::wstring backupFile, err;
            size_t fixed = 0;
            bool ok=FixRegistryDoctorItems(startupReport_.doctorItems, Engine::DefaultBackupDirectory(), backupFile, fixed, err);
            RecordOperation(L"注册表修复",L"自启与注册表",ok?L"完成":L"失败",fixed,0,0,err,backupFile);
            if(ok){
                startupStatus_ = sysclean::i18n::Text(L"已修复 ") + std::to_wstring(fixed) + sysclean::i18n::Text(L" 项注册表异常") +
                                 (backupFile.empty() ? L"" : sysclean::i18n::Text(L"（已备份 .reg）"));
            } else {
                startupStatus_ = sysclean::i18n::Text(L"修复失败: ") + err;
            }
            InvalidateRect(hwnd_, nullptr, FALSE);
            return true;
        }
        case HitKind::AppUninstallRun:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(startupReport_.installedApps.size())) {
                const auto& app = startupReport_.installedApps[hit.indexA];
                std::wstring msg = sysclean::i18n::Text(L"即将启动官方卸载程序：\n") + app.displayName + sysclean::i18n::Text(L"\n\n卸载完成后可继续扫描该软件残留目录。是否继续？");
                if (sysclean::i18n::LocalizedMessageBox(hwnd_, msg.c_str(), sysclean::i18n::Text(L"SysClean 强力卸载"), MB_ICONQUESTION | MB_YESNO) == IDYES) {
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
                            statusText_ = sysclean::i18n::Text(L"已自动扫描到「") + app.displayName + sysclean::i18n::Text(L"」卸载残留，请勾选清理");
                        } else {
                            startupStatus_ = sysclean::i18n::Text(L"未检测到「") + app.displayName + sysclean::i18n::Text(L"」的明显残留目录");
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
                    startupStatus_ = sysclean::i18n::Text(L"已结束占用进程 PID ") + std::to_wstring(hit.indexA);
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
        DrawTextLine(sysclean::i18n::Text(L"正在扫描启动项、右键菜单与组件..."), D2D1::RectF(centerLeft, 24.0f, centerRight, 48.0f), fmtTitle_, palette_.textPrimary);
        D2D1_RECT_F track = D2D1::RectF(centerLeft, 68.0f, centerRight, 76.0f);
        FillRounded(track, 4.0f, palette_.trackBg);
        FillRounded(D2D1::RectF(track.left, track.top, track.left + (track.right - track.left) * 0.6f, track.bottom), 4.0f, palette_.accent);
    } else {
        std::wstring hero = std::to_wstring(startupReport_.startupItems.size()) + sysclean::i18n::Text(L" 自启 · ") +
                            std::to_wstring(startupReport_.doctorItems.size()) + sysclean::i18n::Text(L" 异常");
        DrawTextLine(hero, D2D1::RectF(centerLeft, 18.0f, centerRight, 52.0f), fmtHero_, palette_.accent);
        std::wstring sub = sysclean::i18n::Text(L"与任务管理器 StartupApproved 实时同步 · 含计划任务、第三方服务、右键菜单、PATH 与占用解锁");
        DrawTextLine(sub, D2D1::RectF(centerLeft, 55.0f, centerRight, 76.0f), fmtCaption_, palette_.textSecondary);
    }

    D2D1_RECT_F cta = D2D1::RectF(w - 22.0f - 192.0f, 22.0f, w - 22.0f, 62.0f);
    int idx = static_cast<int>(hits_.size());
    hits_.push_back({cta, HitKind::StartupRefresh, -1, -1});
    DrawButton(cta, startupScanning_ ? sysclean::i18n::Text(L"正在扫描...") : sysclean::i18n::Text(L"重新扫描组件"), true, false, hoveredHit_ == idx, fmtCenterBtn_, startupScanning_);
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
        {StartupSubMode::Autoruns, sysclean::i18n::Text(L"四大自启渠道"), startupReport_.startupItems.size()},
        {StartupSubMode::RegistryDoctor, sysclean::i18n::Text(L"右键与注册表排障"), startupReport_.doctorItems.size()},
        {StartupSubMode::FileUnlocker, sysclean::i18n::Text(L"文件占用解锁"), lockedProcs_.size()}
    };
    for (int i = 0; i < 3; ++i) {
        D2D1_RECT_F card = D2D1::RectF(12.0f, y, kSidebarWidth - 12.0f, y + 54.0f);
        bool active = (startupSub_ == specs[i].m);
        int idx = static_cast<int>(hits_.size());
        hits_.push_back({card, HitKind::StartupSubTab, static_cast<int>(specs[i].m), -1});
        FillRounded(card, 8.0f, active ? palette_.cardActiveBg : (hoveredHit_ == idx ? palette_.cardHoverBg : palette_.cardBg));
        if (active) FillRounded(D2D1::RectF(card.left + 2, card.top + 10, card.left + 5.5f, card.bottom - 10), 2.0f, palette_.accent);
        DrawTextLine(specs[i].title, D2D1::RectF(card.left + 16, card.top + 8, card.right - 56, card.top + 30), fmtBodyBold_, palette_.textPrimary);
        DrawTextLine(std::to_wstring(specs[i].cnt) + sysclean::i18n::Text(L" 项"), D2D1::RectF(card.right - 64, card.top, card.right - 12, card.bottom),
                     fmtRightBody_, active ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
        y += 62.0f;
    }

    y += 12.0f;
    D2D1_RECT_F lockBtn = D2D1::RectF(16.0f, y, kSidebarWidth - 16.0f, y + 36.0f);
    int lIdx = static_cast<int>(hits_.size());
    hits_.push_back({lockBtn, HitKind::LockInspectPick, -1, -1});
    DrawButton(lockBtn, sysclean::i18n::Text(L"检测文件占用解锁..."), false, false, hoveredHit_ == lIdx, fmtBodyBold_);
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

    const wchar_t* title = (startupSub_ == StartupSubMode::Autoruns) ? sysclean::i18n::Text(L"启动项管理（Run / 启动目录 / 计划任务 / 服务）") :
                           (startupSub_ == StartupSubMode::RegistryDoctor) ? sysclean::i18n::Text(L"右键菜单与注册表排障（PATH / 防火墙 / 文件关联）") :
                           sysclean::i18n::Text(L"文件占用进程检测与解锁（Restart Manager）");
    DrawTextLine(title, D2D1::RectF(left + 20.0f, tb.top, w - 180.0f, tb.bottom), fmtTitle_, palette_.textPrimary);

    if (startupSub_ == StartupSubMode::RegistryDoctor) {
        size_t selCnt = 0;
        for (const auto& d : startupReport_.doctorItems) if (d.selected) ++selCnt;
        D2D1_RECT_F fixBtn = D2D1::RectF(w - 154.0f, tb.top + 11.0f, w - 18.0f, tb.bottom - 11.0f);
        int fIdx = static_cast<int>(hits_.size());
        if (selCnt > 0) hits_.push_back({fixBtn, HitKind::DoctorFixSelected, -1, -1});
        DrawButton(fixBtn, (sysclean::i18n::Text(L"修复选中 (") + std::to_wstring(selCnt) + L")").c_str(), true, false, hoveredHit_ == fIdx, fmtBadge_, selCnt == 0);
    }

    D2D1_RECT_F view = D2D1::RectF(left, tb.bottom, w, bottom);
    rt_->PushAxisAlignedClip(view, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    float padX = 20.0f;
    float cardW = (w - left) - padX * 2.0f - 8.0f;
    float startY = view.top + 14.0f;
    float y = startY - startupScroll_;

    if (startupSub_ == StartupSubMode::Autoruns) {
        const wchar_t* chLabels[4] = {sysclean::i18n::Text(L"注册表 Run"), sysclean::i18n::Text(L"启动目录"), sysclean::i18n::Text(L"计划任务"), sysclean::i18n::Text(L"第三方服务")};
        for (size_t i = 0; i < startupReport_.startupItems.size(); ++i) {
            const auto& it = startupReport_.startupItems[i];
            D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 54.0f);
            if (row.bottom >= view.top - 16 && row.top <= view.bottom + 16) {
                FillRounded(row, 8.0f, palette_.cardBg);
                StrokeRounded(row, 8.0f, palette_.border, 1.0f);
                DrawTextLine(it.name, D2D1::RectF(row.left + 14, row.top + 6, row.right - 220, row.top + 27), fmtBodyBold_, palette_.textPrimary);
                float px = row.right - 110.0f;
                DrawPillBadge(px, row.top + 18.0f, chLabels[static_cast<int>(it.channel)], palette_.accent, palette_.accentSoft, false);
                if (it.fileMissing) DrawPillBadge(px, row.top + 18.0f, sysclean::i18n::Text(L"目标缺失"), palette_.deep, palette_.deepSoft, false);
                if (it.isPplProtected) DrawPillBadge(px, row.top + 18.0f, sysclean::i18n::Text(L"PPL 内核保护"), palette_.locked, palette_.lockedSoft, false);
                else if (it.hasDenyConfigDacl) DrawPillBadge(px, row.top + 18.0f, sysclean::i18n::Text(L"厂商 DACL 锁"), palette_.moderate, palette_.moderateSoft, false);
                DrawTextLine(it.command, D2D1::RectF(row.left + 14, row.top + 28, row.right - 112, row.top + 46), fmtMono_, palette_.textMuted);

                D2D1_RECT_F tg = D2D1::RectF(row.right - 92, row.top + 14, row.right - 14, row.bottom - 14);
                int ti = static_cast<int>(hits_.size());
                hits_.push_back({tg, HitKind::StartupToggleItem, static_cast<int>(i), -1});
                DrawButton(tg, it.enabled ? sysclean::i18n::Text(L"已启用") : sysclean::i18n::Text(L"已禁用"), it.enabled, false, hoveredHit_ == ti, fmtBadge_);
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
                    DrawButton(tg, it.isDisabled ? sysclean::i18n::Text(L"已禁用") : sysclean::i18n::Text(L"禁用项"), !it.isDisabled, false, hoveredHit_ == ti, fmtBadge_);
                }
            }
            y += 60.0f;
        }
    } else {
        if (!lockedProcs_.empty()) {
            DrawTextLine(sysclean::i18n::Text(L"占用进程检测结果: ") + lockedInspectTarget_, D2D1::RectF(left + padX, y, left + padX + cardW, y + 24), fmtBodyBold_, palette_.moderate);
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
                DrawButton(kb, lp.canTerminate ? sysclean::i18n::Text(L"结束进程") : sysclean::i18n::Text(L"系统保护"), false, lp.canTerminate, hoveredHit_ == ki, fmtBadge_, !lp.canTerminate);
                y += 54.0f;
            }
        } else {
            DrawTextLine(sysclean::i18n::Text(L"点击左侧“检测文件占用解锁...”选择被占用的文件或目录"),
                         D2D1::RectF(view.left + 20.0f, view.top + 100.0f, view.right - 20.0f, view.top + 130.0f),
                         fmtTitle_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
            DrawTextLine(sysclean::i18n::Text(L"完整多版本软件卸载与强力删除已升级为顶部独立标签「应用卸载」"),
                         D2D1::RectF(view.left + 20.0f, view.top + 136.0f, view.right - 20.0f, view.top + 162.0f),
                         fmtCaption_, palette_.accent, DWRITE_TEXT_ALIGNMENT_CENTER);
        }
    }

    startupContentH_ = (y + startupScroll_) - startY;
    rt_->PopAxisAlignedClip();
}

} // namespace sysclean::ui
