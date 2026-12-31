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

float MeasureWrappedHeight(IDWriteFactory* factory, IDWriteTextFormat* fmt, const std::wstring& text, float maxW, float minH) {
    if (text.empty() || maxW <= 20.0f || !factory || !fmt) return minH;
    IDWriteTextLayout* layout = nullptr;
    float h = minH;
    if (SUCCEEDED(factory->CreateTextLayout(text.c_str(), static_cast<UINT32>(text.size()), fmt, maxW, 600.0f, &layout)) && layout) {
        layout->SetWordWrapping(DWRITE_WORD_WRAPPING_WRAP);
        DWRITE_TEXT_METRICS m = {};
        if (SUCCEEDED(layout->GetMetrics(&m))) h = std::max(minH, m.height);
        layout->Release();
    }
    return h;
}

void DrawWrappedText(ID2D1HwndRenderTarget* rt, ID2D1SolidColorBrush* brush, IDWriteFactory* factory,
                     const std::wstring& text, const D2D1_RECT_F& r, IDWriteTextFormat* fmt, const Color& c) {
    if (!rt || !brush || !factory || !fmt || text.empty() || r.right <= r.left) return;
    IDWriteTextLayout* layout = nullptr;
    if (SUCCEEDED(factory->CreateTextLayout(text.c_str(), static_cast<UINT32>(text.size()), fmt,
                                            r.right - r.left, std::max(16.0f, r.bottom - r.top), &layout)) && layout) {
        layout->SetWordWrapping(DWRITE_WORD_WRAPPING_WRAP);
        brush->SetColor(c.ToD2D());
        rt->DrawTextLayout(D2D1::Point2F(r.left, r.top), layout, brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
        layout->Release();
    }
}

std::vector<float> AllocateTabWidths(IDWriteFactory* factory, IDWriteTextFormat* fmt,
                                     const std::vector<const wchar_t*>& labels, float totalW) {
    std::vector<float> ideal;
    ideal.reserve(labels.size());
    float sum = 0.0f;
    for (const wchar_t* s : labels) {
        float iw = std::max(84.0f, MeasureTextWidth(factory, fmt, s) + 28.0f);
        ideal.push_back(iw);
        sum += iw;
    }
    std::vector<float> out(labels.size(), 0.0f);
    if (sum <= totalW && sum > 0.0f) {
        for (size_t i = 0; i < labels.size(); ++i) out[i] = std::min(ideal[i] + 12.0f, totalW / static_cast<float>(labels.size()) + 48.0f);
        float used = 0.0f;
        for (float v : out) used += v;
        if (used > totalW) {
            float scale = totalW / used;
            for (float& v : out) v *= scale;
        }
    } else if (sum > 0.0f) {
        float scale = totalW / sum;
        for (size_t i = 0; i < labels.size(); ++i) out[i] = ideal[i] * scale;
    }
    return out;
}

bool CanCleanDoctorItem(const RegistryDoctorItem& it) {
    return it.kind != DoctorItemKind::ContextMenuHandler || it.isDead;
}

const wchar_t* DoctorKindLabel(DoctorItemKind kind) {
    switch (kind) {
        case DoctorItemKind::ContextMenuHandler: return sysclean::i18n::Text(L"右键菜单");
        case DoctorItemKind::PathDeadOrDuplicate: return sysclean::i18n::Text(L"PATH 异常");
        case DoctorItemKind::FirewallDeadRule: return sysclean::i18n::Text(L"防火墙规则");
        case DoctorItemKind::BrokenFileAssoc: return sysclean::i18n::Text(L"文件关联");
    }
    return L"";
}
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
        case HitKind::StartupChannelFilter:
            startupChannelFilter_ = hit.indexA;
            startupDetail_ = -1;
            startupScroll_ = 0.0f;
            InvalidateRect(hwnd_, nullptr, FALSE);
            return true;
        case HitKind::StartupDetails:
            startupDetail_ = (startupDetail_ == hit.indexA) ? -1 : hit.indexA;
            InvalidateRect(hwnd_, nullptr, FALSE);
            return true;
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
                bool completed = SetStartupItemEnabled(it, wantEnable, err, false);
                if (completed) {
                    startupStatus_ = (it.enabled ? sysclean::i18n::Text(L"已启用启动项: ") : sysclean::i18n::Text(L"已禁用启动项: ")) + it.name;
                } else if (it.channel == StartupChannel::ThirdPartyService && it.hasDenyConfigDacl && !it.isPplProtected) {
                    std::wstring msg = sysclean::i18n::Text(L"服务「") + it.name + sysclean::i18n::Text(L"」的权限规则拒绝修改服务配置。是否将原始 DACL 保存到历史记录，临时解除限制并在恢复权限后更改启动类型？");
                    if (sysclean::i18n::LocalizedMessageBox(hwnd_, msg.c_str(), sysclean::i18n::Text(L"SysClean — 移除服务防修改 DACL 锁"),
                                    MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) == IDYES) {
                        completed = SetStartupItemEnabled(it, wantEnable, err, true);
                        if (completed) {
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
                RecordOperation(L"启动项",it.name,completed?L"成功":L"未完成",1,0,0,startupStatus_);
                if (it.daclRestoreFailed) {
                    sysclean::i18n::LocalizedMessageBox(hwnd_, startupStatus_.c_str(),
                        sysclean::i18n::Text(L"SysClean — 服务 DACL 恢复失败"), MB_OK | MB_ICONERROR);
                }
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return true;
        case HitKind::DoctorToggleItem:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(startupReport_.doctorItems.size())) {
                auto& it = startupReport_.doctorItems[hit.indexA];
                if (!CanCleanDoctorItem(it)) return true;
                it.selected = !it.selected;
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
            size_t selPath = 0;
            size_t selDelete = 0;
            for (const auto& d : startupReport_.doctorItems) {
                if (!d.selected || !CanCleanDoctorItem(d)) continue;
                if (d.kind == DoctorItemKind::PathDeadOrDuplicate) ++selPath;
                else ++selDelete;
            }
            size_t selCnt = selPath + selDelete;
            if (selCnt == 0) return true;
            std::wstring confirmMsg;
            if (selDelete > 0) {
                confirmMsg += std::wstring(sysclean::i18n::Text(L"将永久删除 ")) + std::to_wstring(selDelete) +
                              sysclean::i18n::Text(L" 项失效注册表键/值。") + L"\n";
            }
            if (selPath > 0) {
                confirmMsg += std::wstring(sysclean::i18n::Text(L"将清理 ")) + std::to_wstring(selPath) +
                              sysclean::i18n::Text(L" 项失效或重复的 PATH 条目（保留其余正常路径）。") + L"\n";
            }
            confirmMsg += L"\n";
            confirmMsg += sysclean::i18n::Text(L"操作前将自动导出 .reg 备份，可在「操作历史 → 注册表备份」中恢复。是否继续？");
            if (sysclean::i18n::LocalizedMessageBox(hwnd_, confirmMsg.c_str(), sysclean::i18n::Text(L"确认清理/修复"),
                                                    MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) {
                return true;
            }
            std::wstring backupFile, err;
            size_t fixed = 0;
            bool ok=FixRegistryDoctorItems(startupReport_.doctorItems, Engine::DefaultBackupDirectory(), backupFile, fixed, err);
            RecordOperation(L"注册表修复",L"自启与注册表",ok?L"完成":L"失败",fixed,0,0,err,backupFile);
            if(ok){
                startupStatus_ = sysclean::i18n::Text(L"已清理/修复 ") + std::to_wstring(fixed) + sysclean::i18n::Text(L" 项注册表异常") +
                                 (backupFile.empty() ? L"" : sysclean::i18n::Text(L"（已备份 .reg）"));
            } else {
                startupStatus_ = sysclean::i18n::Text(L"修复失败: ") + err;
            }
            InvalidateRect(hwnd_, nullptr, FALSE);
            return true;
        }
        case HitKind::LockInspectPick:
            PickFileForLockCheck();
            return true;
        case HitKind::LockKillPid:
            if (hit.indexA > 0) {
                std::wstring err;
                uint64_t expectedStart = 0;
                std::wstring procDesc = L"PID " + std::to_wstring(hit.indexA);
                if (hit.indexB >= 0 && hit.indexB < static_cast<int>(lockedProcs_.size()) &&
                    lockedProcs_[hit.indexB].pid == static_cast<uint32_t>(hit.indexA)) {
                    const auto& lp = lockedProcs_[hit.indexB];
                    expectedStart = lp.processStartTime;
                    procDesc = lp.appName + L" (PID " + std::to_wstring(lp.pid) + L")";
                    if (!lp.imagePath.empty()) procDesc += L"\n" + lp.imagePath;
                }
                std::wstring msg = std::wstring(sysclean::i18n::Text(L"将尝试结束以下占用进程（未保存数据可能丢失）：")) + L"\n\n" +
                                   procDesc + L"\n\n" + sysclean::i18n::Text(L"确定要继续结束进程吗？");
                if (sysclean::i18n::LocalizedMessageBox(hwnd_, msg.c_str(), sysclean::i18n::Text(L"确认结束进程"),
                                                        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) {
                    return true;
                }
                if (TerminateLockingProcess(static_cast<uint32_t>(hit.indexA), err, expectedStart)) {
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
    (void)centerRight;
    float pad = DipWidth() < 1000.0f ? 16.0f : 24.0f;
    bool busy = startupScanning_;
    const wchar_t* ctaLabel = busy ? sysclean::i18n::Text(L"正在处理...") : sysclean::i18n::Text(L"重新扫描组件");
    float ctaW = std::clamp(MeasureTextWidth(dwriteFactory_, fmtCenterBtn_, ctaLabel) + 32.0f, 148.0f, 240.0f);
    D2D1_RECT_F cta = D2D1::RectF(w - pad - ctaW, 20.0f, w - pad, 56.0f);
    DrawTextLine(sysclean::i18n::Text(L"启动与注册表"), D2D1::RectF(centerLeft, 20.0f, cta.left - 16.0f, 56.0f), fmtPage_, palette_.textPrimary);
    int idx = static_cast<int>(hits_.size());
    if (!busy) hits_.push_back({cta, HitKind::StartupRefresh, -1, -1});
    DrawButton(cta, ctaLabel, true, false, !busy && hoveredHit_ == idx, fmtCenterBtn_, busy);
}

void MainWindow::DrawStartupSidebar(float h) { (void)h; }

void MainWindow::DrawStartupInspector(float w, float h) {
    using sysclean::i18n::Text;
    float left = 0.0f;
    float padX = DipWidth() < 1000.0f ? 16.0f : 24.0f;
    float top = kHeaderHeight + 1.0f;
    float bottom = h - kStatusBarHeight;

    const struct { StartupSubMode value; const wchar_t* label; } tabs[] = {
        {StartupSubMode::Autoruns, L"启动项"},
        {StartupSubMode::RegistryDoctor, L"右键与注册表排障"},
        {StartupSubMode::FileUnlocker, L"文件占用解锁"}};
    std::vector<const wchar_t*> tabLabels;
    for (const auto& t : tabs) tabLabels.push_back(Text(t.label));
    std::vector<float> tabWidths = AllocateTabWidths(dwriteFactory_, fmtBadge_, tabLabels, std::max(240.0f, w - padX * 2.0f));
    float tabX = padX;
    for (size_t ti = 0; ti < 3; ++ti) {
        D2D1_RECT_F rect = D2D1::RectF(tabX, top, tabX + tabWidths[ti], top + 40.0f);
        int idx = static_cast<int>(hits_.size());
        hits_.push_back({rect, HitKind::StartupSubTab, static_cast<int>(tabs[ti].value), -1});
        DrawTab(rect, tabLabels[ti], startupSub_ == tabs[ti].value, hoveredHit_ == idx);
        tabX += tabWidths[ti];
    }
    top += 40.0f;

    D2D1_RECT_F tb = D2D1::RectF(left, top, w, top + kToolbarHeight);
    brush_->SetColor(palette_.windowBg.ToD2D());
    rt_->FillRectangle(tb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(left, tb.bottom), D2D1::Point2F(w, tb.bottom), brush_, 1.0f);

    float titleRight = w - padX;
    if (startupSub_ == StartupSubMode::FileUnlocker) {
        const wchar_t* pickLbl = Text(L"检测文件占用解锁...");
        float pickW = std::clamp(MeasureTextWidth(dwriteFactory_, fmtBadge_, pickLbl) + 28.0f, 152.0f, 240.0f);
        D2D1_RECT_F pick = D2D1::RectF(w - padX - pickW, tb.top + 10.0f, w - padX, tb.bottom - 10.0f);
        int idx = static_cast<int>(hits_.size());
        hits_.push_back({pick, HitKind::LockInspectPick, -1, -1});
        DrawButton(pick, pickLbl, false, false, hoveredHit_ == idx, fmtBadge_);
        titleRight = pick.left - 12.0f;
    } else if (startupSub_ == StartupSubMode::RegistryDoctor) {
        size_t selPath = 0;
        size_t selDelete = 0;
        for (const auto& d : startupReport_.doctorItems) {
            if (!d.selected || !CanCleanDoctorItem(d)) continue;
            if (d.kind == DoctorItemKind::PathDeadOrDuplicate) ++selPath;
            else ++selDelete;
        }
        size_t selCnt = selPath + selDelete;
        const wchar_t* prefix = (selDelete > 0 && selPath == 0) ? Text(L"删除选中 (")
                              : (selPath > 0 && selDelete == 0) ? Text(L"清理 PATH (")
                                                                : Text(L"清理/修复选中 (");
        std::wstring fixLbl = std::wstring(prefix) + std::to_wstring(selCnt) + L")";
        float fixW = std::clamp(MeasureTextWidth(dwriteFactory_, fmtBadge_, fixLbl.c_str()) + 28.0f, 144.0f, 240.0f);
        D2D1_RECT_F fixBtn = D2D1::RectF(w - padX - fixW, tb.top + 10.0f, w - padX, tb.bottom - 10.0f);
        int fIdx = static_cast<int>(hits_.size());
        if (selCnt > 0) hits_.push_back({fixBtn, HitKind::DoctorFixSelected, -1, -1});
        DrawButton(fixBtn, fixLbl.c_str(), true, selDelete > 0, selCnt > 0 && hoveredHit_ == fIdx, fmtBadge_, selCnt == 0);
        titleRight = fixBtn.left - 12.0f;
    }

    const wchar_t* title = (startupSub_ == StartupSubMode::Autoruns) ? Text(L"启动项管理") :
                           (startupSub_ == StartupSubMode::RegistryDoctor) ? Text(L"右键与注册表排障 (PATH / 防火墙 / 关联)") :
                           Text(L"文件占用检测与解锁");
    DrawTextLine(title, D2D1::RectF(left + padX, tb.top, std::max(left + padX + 80.0f, titleRight), tb.bottom), fmtTitle_, palette_.textPrimary);

    float viewTop = tb.bottom;
    if (startupSub_ == StartupSubMode::Autoruns) {
        const wchar_t* filters[] = {L"全部", L"注册表 Run", L"启动目录", L"计划任务", L"第三方服务"};
        std::vector<const wchar_t*> fLabels;
        for (const wchar_t* f : filters) fLabels.push_back(Text(f));
        float availW = std::max(260.0f, w - padX * 2.0f);
        std::vector<float> fw(5, 0.0f);
        float sum = 0.0f;
        for (int i = 0; i < 5; ++i) {
            fw[i] = std::max(64.0f, MeasureTextWidth(dwriteFactory_, fmtBadge_, fLabels[i]) + 24.0f);
            sum += fw[i] + 6.0f;
        }
        if (sum > availW) {
            float scale = availW / sum;
            for (int i = 0; i < 5; ++i) fw[i] = std::max(52.0f, fw[i] * scale);
        }
        float x = padX;
        for (int i = 0; i < 5; ++i) {
            D2D1_RECT_F rect = D2D1::RectF(x, viewTop + 6.0f, x + fw[i], viewTop + 36.0f);
            int idx = static_cast<int>(hits_.size());
            hits_.push_back({rect, HitKind::StartupChannelFilter, i - 1, -1});
            DrawButton(rect, fLabels[i], startupChannelFilter_ == i - 1, false, hoveredHit_ == idx, fmtBadge_);
            x += fw[i] + 6.0f;
        }
        brush_->SetColor(palette_.divider.ToD2D());
        rt_->DrawLine(D2D1::Point2F(left, viewTop + 44.0f), D2D1::Point2F(w, viewTop + 44.0f), brush_, 1.0f);
        viewTop += 44.0f;
    }

    D2D1_RECT_F view = D2D1::RectF(left, viewTop, w, bottom);
    rt_->PushAxisAlignedClip(view, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    float cardW = (w - left) - padX * 2.0f - 10.0f;
    float startY = view.top + 14.0f;
    float y = startY - startupScroll_;

    if (startupSub_ == StartupSubMode::Autoruns) {
        const wchar_t* chLabels[4] = {Text(L"注册表 Run"), Text(L"启动目录"), Text(L"计划任务"), Text(L"第三方服务")};
        const wchar_t* enLbl = Text(L"已启用");
        const wchar_t* disLbl = Text(L"已禁用");
        float toggleW = std::clamp(std::max(MeasureTextWidth(dwriteFactory_, fmtBadge_, enLbl),
                                            MeasureTextWidth(dwriteFactory_, fmtBadge_, disLbl)) + 44.0f, 92.0f, 136.0f);
        const wchar_t* detailOnLbl = Text(L"收起");
        const wchar_t* detailOffLbl = Text(L"详情");
        float detailBtnW = std::clamp(std::max(MeasureTextWidth(dwriteFactory_, fmtBadge_, detailOnLbl),
                                               MeasureTextWidth(dwriteFactory_, fmtBadge_, detailOffLbl)) + 20.0f, 60.0f, 96.0f);

        size_t shown = 0;
        for (size_t i = 0; i < startupReport_.startupItems.size(); ++i) {
            const auto& it = startupReport_.startupItems[i];
            if (startupChannelFilter_ >= 0 && static_cast<int>(it.channel) != startupChannelFilter_) continue;
            ++shown;
            const bool expanded = (startupDetail_ == static_cast<int>(i));

            float baseH = 68.0f;
            float extraH = 0.0f;
            std::wstring fullSrc = std::wstring(Text(L"来源: ")) + (it.location.empty() ? Text(L"未提供") : it.location);
            if (!it.valueName.empty()) fullSrc += L"  /  " + it.valueName;
            std::wstring fullCmd = std::wstring(Text(L"命令: ")) + (it.command.empty() ? Text(L"未提供") : it.command);
            float innerW = std::max(120.0f, cardW - 60.0f);
            float srcH = 0.0f, cmdH = 0.0f;
            if (expanded) {
                srcH = MeasureWrappedHeight(dwriteFactory_, fmtCaption_, fullSrc, innerW, 18.0f);
                cmdH = MeasureWrappedHeight(dwriteFactory_, fmtMono_, fullCmd, innerW, 18.0f);
                extraH = 12.0f + srcH + 6.0f + cmdH + 14.0f;
            }
            float rowH = baseH + extraH;

            D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + rowH);
            if (row.bottom >= view.top - 16.0f && row.top <= view.bottom + 16.0f) {
                FillRounded(row, 8.0f, palette_.cardBg);
                StrokeRounded(row, 8.0f, expanded ? palette_.accent : palette_.border, 1.0f);

                // Toggle switch + text button on the right
                D2D1_RECT_F tg = D2D1::RectF(row.right - 14.0f - toggleW, row.top + 19.0f, row.right - 14.0f, row.top + 49.0f);
                int ti = PushClippedHit(tg, view, HitKind::StartupToggleItem, static_cast<int>(i), -1);
                bool tgHover = (ti >= 0 && hoveredHit_ == ti);
                FillRounded(tg, 6.0f, tgHover ? palette_.cardHoverBg : palette_.itemRowBg);
                StrokeRounded(tg, 6.0f, it.enabled ? palette_.accent : palette_.borderStrong, 1.0f);
                // Switch pill indicator
                D2D1_RECT_F swTrack = D2D1::RectF(tg.left + 8.0f, tg.top + 9.0f, tg.left + 30.0f, tg.top + 21.0f);
                FillRounded(swTrack, 6.0f, it.enabled ? palette_.accent : palette_.trackBg);
                float knobX = it.enabled ? (swTrack.right - 6.0f) : (swTrack.left + 6.0f);
                brush_->SetColor((it.enabled ? palette_.accentTextOn : palette_.textSecondary).ToD2D());
                rt_->FillEllipse(D2D1::Ellipse(D2D1::Point2F(knobX, (swTrack.top + swTrack.bottom) * 0.5f), 4.0f, 4.0f), brush_);
                DrawTextLine(it.enabled ? enLbl : disLbl, D2D1::RectF(swTrack.right + 5.0f, tg.top, tg.right - 6.0f, tg.bottom),
                             fmtBadge_, it.enabled ? palette_.accent : palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_CENTER);

                // Detail expand button left of toggle
                D2D1_RECT_F db = D2D1::RectF(tg.left - 8.0f - detailBtnW, row.top + 19.0f, tg.left - 8.0f, row.top + 49.0f);
                int di = PushClippedHit(db, view, HitKind::StartupDetails, static_cast<int>(i), -1);
                DrawButton(db, expanded ? detailOnLbl : detailOffLbl, false, false, di >= 0 && hoveredHit_ == di, fmtBadge_);

                // Measure badges before drawing name so zero overlap
                float rightForBadges = db.left - 10.0f;
                float px = rightForBadges;
                DrawPillBadge(px, row.top + 18.0f, chLabels[static_cast<int>(it.channel)], palette_.accent, palette_.accentSoft, false);
                if (it.fileMissing) DrawPillBadge(px, row.top + 18.0f, Text(L"目标缺失"), palette_.deep, palette_.deepSoft, false);
                if (it.isPplProtected) DrawPillBadge(px, row.top + 18.0f, Text(L"PPL 内核保护"), palette_.locked, palette_.lockedSoft, false);
                else if (it.hasDenyConfigDacl) DrawPillBadge(px, row.top + 18.0f, Text(L"厂商 DACL 锁"), palette_.moderate, palette_.moderateSoft, false);

                float nameRight = std::max(row.left + 90.0f, px - 6.0f);
                DrawTextLine(it.name, D2D1::RectF(row.left + 14.0f, row.top + 7.0f, nameRight, row.top + 28.0f), fmtBodyBold_, palette_.textPrimary);

                std::wstring srcLine = std::wstring(Text(L"来源: ")) + (it.location.empty() ? it.publisher : it.location);
                if (!it.publisher.empty() && !it.location.empty()) srcLine += L"  ·  " + it.publisher;
                DrawTextLine(srcLine, D2D1::RectF(row.left + 14.0f, row.top + 29.0f, db.left - 12.0f, row.top + 46.0f), fmtCaption_, palette_.textSecondary);
                DrawTextLine(it.command, D2D1::RectF(row.left + 14.0f, row.top + 46.0f, db.left - 12.0f, row.top + 63.0f), fmtMono_, palette_.textMuted);

                if (expanded) {
                    brush_->SetColor(palette_.divider.ToD2D());
                    rt_->DrawLine(D2D1::Point2F(row.left + 14.0f, row.top + baseH), D2D1::Point2F(row.right - 14.0f, row.top + baseH), brush_, 1.0f);
                    D2D1_RECT_F box = D2D1::RectF(row.left + 28.0f, row.top + baseH + 6.0f, row.right - 12.0f, row.bottom - 8.0f);
                    FillRounded(box, 6.0f, palette_.itemRowBg);
                    brush_->SetColor(palette_.accent.ToD2D());
                    rt_->DrawLine(D2D1::Point2F(row.left + 18.0f, box.top + 4.0f),
                                  D2D1::Point2F(row.left + 18.0f, box.bottom - 4.0f), brush_, 2.5f);
                    float dy = box.top + 6.0f;
                    DrawWrappedText(rt_, brush_, dwriteFactory_, fullSrc, D2D1::RectF(box.left + 10.0f, dy, box.right - 10.0f, dy + srcH + 2.0f),
                                    fmtCaption_, palette_.textSecondary);
                    dy += srcH + 6.0f;
                    DrawWrappedText(rt_, brush_, dwriteFactory_, fullCmd, D2D1::RectF(box.left + 10.0f, dy, box.right - 10.0f, dy + cmdH + 2.0f),
                                    fmtMono_, palette_.textPrimary);
                }
            }
            y += rowH + 6.0f;
        }
        if (startupScanning_ && shown == 0) {
            DrawTextLine(Text(L"正在扫描..."), D2D1::RectF(view.left + padX, view.top + 80.0f, view.right - padX, view.top + 114.0f),
                         fmtTitle_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_CENTER);
            y += 120.0f;
        } else if (shown == 0) {
            const wchar_t* emptyMsg = !startupInitialized_ ? Text(L"点击右上角“重新扫描组件”开始扫描")
                                    : (startupChannelFilter_ >= 0) ? Text(L"当前筛选条件下暂无启动项")
                                                                   : Text(L"未检测到启动项");
            DrawTextLine(emptyMsg, D2D1::RectF(view.left + padX, view.top + 80.0f, view.right - padX, view.top + 114.0f),
                         fmtTitle_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
            if (startupChannelFilter_ >= 0) {
                const wchar_t* showAllLbl = Text(L"显示全部");
                float bw = std::clamp(MeasureTextWidth(dwriteFactory_, fmtBadge_, showAllLbl) + 28.0f, 96.0f, 160.0f);
                float cx = (view.left + view.right) * 0.5f;
                D2D1_RECT_F allBtn = D2D1::RectF(cx - bw * 0.5f, view.top + 122.0f, cx + bw * 0.5f, view.top + 154.0f);
                int ai = PushClippedHit(allBtn, view, HitKind::StartupChannelFilter, -1, -1);
                DrawButton(allBtn, showAllLbl, false, false, ai >= 0 && hoveredHit_ == ai, fmtBadge_);
            }
            y += 160.0f;
        }
    } else if (startupSub_ == StartupSubMode::RegistryDoctor) {
        const wchar_t* disLbl = Text(L"已禁用");
        const wchar_t* actLbl = Text(L"禁用项");
        float tgW = std::clamp(std::max(MeasureTextWidth(dwriteFactory_, fmtBadge_, disLbl),
                                        MeasureTextWidth(dwriteFactory_, fmtBadge_, actLbl)) + 26.0f, 84.0f, 132.0f);

        for (size_t i = 0; i < startupReport_.doctorItems.size(); ++i) {
            const auto& it = startupReport_.doctorItems[i];
            D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 58.0f);
            if (row.bottom >= view.top - 16.0f && row.top <= view.bottom + 16.0f) {
                FillRounded(row, 8.0f, palette_.cardBg);
                StrokeRounded(row, 8.0f, palette_.border, 1.0f);
                const bool selectable = CanCleanDoctorItem(it);
                D2D1_RECT_F cbHit = D2D1::RectF(row.left + 4.0f, row.top + 11.0f, row.left + 40.0f, row.top + 47.0f);
                int ci = selectable ? PushClippedHit(cbHit, view, HitKind::DoctorToggleItem, static_cast<int>(i), -1) : -1;
                D2D1_RECT_F cb = D2D1::RectF(row.left + 13.0f, row.top + 20.0f, row.left + 31.0f, row.top + 38.0f);
                DrawCheckbox(cb, (selectable && it.selected) ? 2 : 0, !selectable, selectable && ci >= 0 && hoveredHit_ == ci);

                float rightLimit = row.right - 14.0f;
                if (it.kind == DoctorItemKind::ContextMenuHandler) {
                    D2D1_RECT_F tg = D2D1::RectF(row.right - 14.0f - tgW, row.top + 14.0f, row.right - 14.0f, row.bottom - 14.0f);
                    int ti = PushClippedHit(tg, view, HitKind::DoctorToggleCtxMenu, static_cast<int>(i), -1);
                    DrawButton(tg, it.isDisabled ? disLbl : actLbl, !it.isDisabled, false, ti >= 0 && hoveredHit_ == ti, fmtBadge_);
                    rightLimit = tg.left - 10.0f;
                }

                float px = rightLimit;
                DrawPillBadge(px, row.top + 19.0f, DoctorKindLabel(it.kind), palette_.accent, palette_.accentSoft, false);
                if (!selectable) DrawPillBadge(px, row.top + 19.0f, Text(L"仅可禁用"), palette_.locked, palette_.lockedSoft, false);
                if (it.isDead) DrawPillBadge(px, row.top + 19.0f, Text(L"已失效"), palette_.deep, palette_.deepSoft, false);
                if (it.isDuplicate) DrawPillBadge(px, row.top + 19.0f, Text(L"重复"), palette_.moderate, palette_.moderateSoft, false);

                float titleRight = std::max(row.left + 100.0f, px - 6.0f);
                DrawTextLine(it.title, D2D1::RectF(row.left + 44.0f, row.top + 8.0f, titleRight, row.top + 29.0f), fmtBodyBold_, palette_.textPrimary);
                DrawTextLine(it.targetDetail.empty() ? it.regPath : it.targetDetail,
                             D2D1::RectF(row.left + 44.0f, row.top + 31.0f, rightLimit, row.top + 49.0f), fmtCaption_, palette_.textMuted);
            }
            y += 64.0f;
        }
        if (startupScanning_ && startupReport_.doctorItems.empty()) {
            DrawTextLine(Text(L"正在扫描..."), D2D1::RectF(view.left + padX, view.top + 80.0f, view.right - padX, view.top + 114.0f),
                         fmtTitle_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_CENTER);
            y += 120.0f;
        } else if (startupReport_.doctorItems.empty()) {
            DrawTextLine(!startupInitialized_ ? Text(L"点击右上角“重新扫描组件”开始扫描") : Text(L"未检测到注册表异常"),
                         D2D1::RectF(view.left + padX, view.top + 80.0f, view.right - padX, view.top + 114.0f),
                         fmtTitle_, startupInitialized_ ? palette_.safe : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
            y += 120.0f;
        }
    } else {
        if (!lockedProcs_.empty()) {
            DrawTextLine(std::wstring(Text(L"占用进程检测结果: ")) + lockedInspectTarget_,
                         D2D1::RectF(left + padX, y, left + padX + cardW, y + 24.0f), fmtBodyBold_, palette_.moderate);
            y += 30.0f;
            const wchar_t* killLbl = Text(L"结束进程");
            const wchar_t* protLbl = Text(L"系统保护");
            float kbW = std::clamp(std::max(MeasureTextWidth(dwriteFactory_, fmtBadge_, killLbl),
                                            MeasureTextWidth(dwriteFactory_, fmtBadge_, protLbl)) + 26.0f, 88.0f, 148.0f);
            for (size_t lpIdx = 0; lpIdx < lockedProcs_.size(); ++lpIdx) {
                const auto& lp = lockedProcs_[lpIdx];
                D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 54.0f);
                if (row.bottom >= view.top - 16.0f && row.top <= view.bottom + 16.0f) {
                    FillRounded(row, 8.0f, palette_.cardBg);
                    StrokeRounded(row, 8.0f, lp.canTerminate ? palette_.moderate : palette_.border, 1.0f);
                    D2D1_RECT_F kb = D2D1::RectF(row.right - 14.0f - kbW, row.top + 11.0f, row.right - 14.0f, row.bottom - 11.0f);
                    int ki = -1;
                    if (lp.canTerminate) ki = PushClippedHit(kb, view, HitKind::LockKillPid, static_cast<int>(lp.pid), static_cast<int>(lpIdx));
                    DrawButton(kb, lp.canTerminate ? killLbl : protLbl, false, lp.canTerminate, ki >= 0 && hoveredHit_ == ki, fmtBadge_, !lp.canTerminate);
                    DrawTextLine(lp.appName + L" (PID " + std::to_wstring(lp.pid) + L")",
                                 D2D1::RectF(row.left + 14.0f, row.top + 7.0f, kb.left - 12.0f, row.top + 27.0f), fmtBodyBold_, palette_.textPrimary);
                    DrawTextLine(lp.imagePath, D2D1::RectF(row.left + 14.0f, row.top + 28.0f, kb.left - 12.0f, row.top + 46.0f), fmtMono_, palette_.textMuted);
                }
                y += 60.0f;
            }
        } else {
            DrawTextLine(Text(L"点击右上角“检测文件占用解锁...”选择被占用的文件或目录"),
                         D2D1::RectF(view.left + padX, view.top + 96.0f, view.right - padX, view.top + 128.0f),
                         fmtTitle_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
            DrawTextLine(Text(L"完整多版本软件卸载与强力删除位于左侧导航「应用卸载」"),
                         D2D1::RectF(view.left + padX, view.top + 134.0f, view.right - padX, view.top + 162.0f),
                         fmtCaption_, palette_.accent, DWRITE_TEXT_ALIGNMENT_CENTER);
            y += 170.0f;
        }
    }

    startupContentH_ = (y + startupScroll_) - startY;
    float viewH = view.bottom - view.top;
    if (startupContentH_ > viewH) {
        float ratio = viewH / startupContentH_;
        float thumbH = std::max(32.0f, viewH * ratio);
        float maxScroll = startupContentH_ - viewH + 28.0f;
        float posRatio = maxScroll > 0.0f ? (startupScroll_ / maxScroll) : 0.0f;
        float ty = view.top + (viewH - thumbH) * std::clamp(posRatio, 0.0f, 1.0f);
        FillRounded(D2D1::RectF(w - 10.0f, ty + 2.0f, w - 4.0f, ty + thumbH - 2.0f), 3.0f, palette_.scrollThumb);
    }
    rt_->PopAxisAlignedClip();
}

} // namespace sysclean::ui
