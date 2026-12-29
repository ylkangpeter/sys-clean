#include "ui/i18n.hpp"
#include "ui/main_window.hpp"
#include "engine/win_utils.hpp"

#include <algorithm>
#include <cstdio>

namespace sysclean::ui {

using namespace util;

namespace {
constexpr UINT WM_APP_WSL_DONE = WM_APP + 107;
}

void MainWindow::EnsureWslInitialized() {
    if (wslInitialized_) return;
    wslInitialized_ = true;
    StartWslRefresh();
}

void MainWindow::StartWslRefresh() {
    if (wslBusy_) return;
    if (wslWorker_.joinable()) wslWorker_.join();
    wslCancel_.store(false);
    wslBusy_ = true;
    hasPendingWslActionMessage_ = false;
    pendingWslActionMessage_.clear();
    SetWslStatus(sysclean::i18n::Text(L"正在读取 WSL 发行版、虚拟盘占盘、.wslconfig / wsl.conf、systemd 服务与 Linux 垃圾..."));
    InvalidateRect(hwnd_, nullptr, FALSE);

    std::wstring preferred;
    if (selectedWslDistroIdx_ >= 0 && selectedWslDistroIdx_ < static_cast<int>(wslReport_.distros.size())) {
        preferred = wslReport_.distros[selectedWslDistroIdx_].name;
    }

    wslWorker_ = std::thread([this, preferred]() {
        pendingWsl_ = GatherWslInfoReport(preferred, wslCancel_);
        PostMessageW(hwnd_, WM_APP_WSL_DONE, 0, 0);
    });
}

void MainWindow::RunWslCompactInteractive() {
    if (wslBusy_ || selectedWslDistroIdx_ < 0 || selectedWslDistroIdx_ >= static_cast<int>(wslReport_.distros.size()) ||
        wslReport_.scannedDistro.empty() || !EqualsI(wslReport_.distros[selectedWslDistroIdx_].name, wslReport_.scannedDistro)) return;
    int idx = selectedWslDistroIdx_;
    const auto distro = wslReport_.distros[idx];

    std::wstring msg = sysclean::i18n::Text(L"即将对 WSL 发行版「") + distro.name + sysclean::i18n::Text(L"」执行物理空间回收：\n\n"
                       L"• 当前虚拟盘大小：") + FormatBytes(distro.vhdxBytes) + sysclean::i18n::Text(L"\n"
                       L"• Linux 内部已用：") + FormatBytes(distro.linuxUsedBytes) + sysclean::i18n::Text(L"\n"
                       L"• 预计可回收空间：约 ") + FormatBytes(distro.reclaimableVhdxBytes) + sysclean::i18n::Text(L"\n\n"
                       L"注意：压缩过程中需要执行 wsl --shutdown 暂时关闭所有 WSL 终端。\n"
                       L"请先保存 Linux 内未保存的工作，是否继续？");
    if (sysclean::i18n::LocalizedMessageBox(hwnd_, msg.c_str(), sysclean::i18n::Text(L"SysClean — WSL ext4.vhdx 一键压缩"), MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES) {
        return;
    }

    if (wslWorker_.joinable()) wslWorker_.join();
    wslCancel_.store(false);
    hasPendingWslActionMessage_ = false;
    pendingWslActionMessage_.clear();
    wslBusy_ = true;
    SetWslStatus(sysclean::i18n::Text(L"正在准备压缩 ") + distro.vhdxPath + L"...");
    InvalidateRect(hwnd_, nullptr, FALSE);

    wslWorker_ = std::thread([this, distro]() {
        auto res = CompactWslVhdx(distro, wslCancel_, [this](const std::wstring& st) {
            SetWslStatus(st);
            InvalidateRect(hwnd_, nullptr, FALSE);
        });
        pendingWsl_ = GatherWslInfoReport(distro.name, wslCancel_);
        pendingWslActionMessage_ = res.message;
        hasPendingWslActionMessage_ = true;
        SetWslStatus(res.message);
        PostMessageW(hwnd_, WM_APP_WSL_DONE, 0, 0);
    });
}

bool MainWindow::HandleWslClick(const HitRect& hit) {
    if (wslBusy_ && hit.kind >= HitKind::WslRefresh && hit.kind <= HitKind::WslCompactVhdx) return true;
    const bool bound = selectedWslDistroIdx_ >= 0 && selectedWslDistroIdx_ < static_cast<int>(wslReport_.distros.size()) &&
        !wslReport_.scannedDistro.empty() && EqualsI(wslReport_.distros[selectedWslDistroIdx_].name, wslReport_.scannedDistro);
    const std::wstring curDistro = bound ? wslReport_.scannedDistro : L"";
    switch (hit.kind) {
        case HitKind::WslRefresh:
            StartWslRefresh();
            return true;
        case HitKind::WslSelectDistro:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(wslReport_.distros.size())) {
                selectedWslDistroIdx_ = hit.indexA;
                StartWslRefresh();
            }
            return true;
        case HitKind::WslSubTab:
            wslSub_ = static_cast<WslSubMode>(hit.indexA);
            wslScroll_ = 0.0f;
            InvalidateRect(hwnd_, nullptr, FALSE);
            return true;
        case HitKind::WslToggleGlobalBool:
            if (hit.indexA == 0) wslReport_.globalConfig.sparseVhd = !wslReport_.globalConfig.sparseVhd;
            else if (hit.indexA == 1) wslReport_.globalConfig.dnsTunneling = !wslReport_.globalConfig.dnsTunneling;
            else if (hit.indexA == 2) wslReport_.globalConfig.autoProxy = !wslReport_.globalConfig.autoProxy;
            else if (hit.indexA == 3) wslReport_.globalConfig.guiApplications = !wslReport_.globalConfig.guiApplications;
            InvalidateRect(hwnd_, nullptr, FALSE);
            return true;
        case HitKind::WslCycleMemory: {
            const wchar_t* opts[] = {L"", L"4GB", L"8GB", L"12GB", L"16GB", L"24GB", L"32GB"};
            int cur = 0;
            for (int i = 0; i < 7; ++i) if (EqualsI(wslReport_.globalConfig.memory, opts[i])) cur = i;
            wslReport_.globalConfig.memory = opts[(cur + 1) % 7];
            InvalidateRect(hwnd_, nullptr, FALSE);
            return true;
        }
        case HitKind::WslCycleAutoReclaim: {
            const wchar_t* opts[] = {L"", L"gradual", L"dropCache", L"disabled"};
            int cur = 0;
            for (int i = 0; i < 4; ++i) if (EqualsI(wslReport_.globalConfig.autoMemoryReclaim, opts[i])) cur = i;
            wslReport_.globalConfig.autoMemoryReclaim = opts[(cur + 1) % 4];
            InvalidateRect(hwnd_, nullptr, FALSE);
            return true;
        }
        case HitKind::WslCycleNetMode: {
            const wchar_t* opts[] = {L"", L"mirrored", L"nat"};
            int cur = 0;
            for (int i = 0; i < 3; ++i) if (EqualsI(wslReport_.globalConfig.networkingMode, opts[i])) cur = i;
            wslReport_.globalConfig.networkingMode = opts[(cur + 1) % 3];
            InvalidateRect(hwnd_, nullptr, FALSE);
            return true;
        }
        case HitKind::WslSaveGlobal: {
            std::wstring err;
            if (SaveGlobalWslConfig(wslReport_.globalConfig, err)) SetWslStatus(sysclean::i18n::Text(L"已保存 .wslconfig（自动备份 .bak，重启 WSL 后生效）"));
            else SetWslStatus(err);
            InvalidateRect(hwnd_, nullptr, FALSE);
            return true;
        }
        case HitKind::WslToggleConfBool:
            if (hit.indexA == 0) wslReport_.distroConf.bootSystemd = !wslReport_.distroConf.bootSystemd;
            else if (hit.indexA == 1) wslReport_.distroConf.appendWindowsPath = !wslReport_.distroConf.appendWindowsPath;
            else if (hit.indexA == 2) wslReport_.distroConf.interopEnabled = !wslReport_.distroConf.interopEnabled;
            else if (hit.indexA == 3) wslReport_.distroConf.automountEnabled = !wslReport_.distroConf.automountEnabled;
            else if (hit.indexA == 4) wslReport_.distroConf.generateResolvConf = !wslReport_.distroConf.generateResolvConf;
            InvalidateRect(hwnd_, nullptr, FALSE);
            return true;
        case HitKind::WslSaveConf:
            if (!curDistro.empty()) {
                std::wstring err;
                if (SaveDistroWslConf(curDistro, wslReport_.distroConf, err)) SetWslStatus(sysclean::i18n::Text(L"已保存 /etc/wsl.conf (LF 换行 + .bak 备份，重启 WSL 后生效)"));
                else SetWslStatus(err);
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return true;
        case HitKind::WslToggleServiceSection:
            if (hit.indexA >= 0 && hit.indexA < 3) {
                wslSectionCollapsed_[hit.indexA] = !wslSectionCollapsed_[hit.indexA];
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return true;
        case HitKind::WslExpandService:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(wslReport_.services.size())) {
                wslReport_.services[hit.indexA].expanded = !wslReport_.services[hit.indexA].expanded;
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return true;
        case HitKind::WslToggleService:
            if (!curDistro.empty() && hit.indexA >= 0 && hit.indexA < static_cast<int>(wslReport_.services.size())) {
                if (wslWorker_.joinable()) wslWorker_.join();
                wslCancel_.store(false);
                wslBusy_ = true;
                const int index = hit.indexA;
                auto report = wslReport_;
                SetWslStatus(sysclean::i18n::Text(L"正在更新 WSL 服务..."));
                wslWorker_ = std::thread([this, curDistro, index, report = std::move(report)]() mutable {
                    auto& service = report.services[index];
                    std::wstring err;
                    if (SetWslServiceEnabled(curDistro, service, !service.isEnabled, err, &wslCancel_)) {
                        service.isEnabled = !service.isEnabled;
                        service.enableState = service.isEnabled ? L"enabled" : L"disabled";
                        pendingWslActionMessage_ = (service.isEnabled ? sysclean::i18n::Text(L"已启用 WSL 服务: ") : sysclean::i18n::Text(L"已禁用 WSL 服务: ")) + service.unitName;
                    } else pendingWslActionMessage_ = err;
                    pendingWsl_ = std::move(report);
                    hasPendingWslActionMessage_ = true;
                    PostMessageW(hwnd_, WM_APP_WSL_DONE, 0, 0);
                });
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return true;
        case HitKind::WslToggleCleanItem:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(wslReport_.cleanItems.size())) {
                wslReport_.cleanItems[hit.indexA].selected = !wslReport_.cleanItems[hit.indexA].selected;
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return true;
        case HitKind::WslRunClean:
            if (!curDistro.empty()) {
                const std::wstring confirm = sysclean::i18n::Text(L"即将清理 WSL 发行版「") + curDistro + sysclean::i18n::Text(L"」。文件将永久删除。白名单仅保护直接删除的路径，无法控制 Docker、APT 等外部命令。确认执行？");
                if (sysclean::i18n::LocalizedMessageBox(hwnd_, confirm.c_str(), sysclean::i18n::Text(L"WSL 清理"), MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING) != IDYES) return true;
                if (wslWorker_.joinable()) wslWorker_.join();
                wslCancel_.store(false);
                wslBusy_ = true;
                auto report = wslReport_;
                SetWslStatus(sysclean::i18n::Text(L"正在清理 WSL 垃圾..."));
                wslWorker_ = std::thread([this, curDistro, report = std::move(report)]() mutable {
                    std::wstring notes;
                    uint64_t freed = CleanWslGarbage(curDistro, report.cleanItems, wslCancel_, notes);
                    report.cleanItems.erase(std::remove_if(report.cleanItems.begin(), report.cleanItems.end(), [](const WslCleanItem& c) { return c.cleaned; }), report.cleanItems.end());
                    pendingWslActionMessage_ = !notes.empty() ? notes : sysclean::i18n::Text(L"WSL 内部清理完成，逻辑释放 ") + FormatBytes(freed) + sysclean::i18n::Text(L"（点击左侧压缩回收 .vhdx 可退回宿主机）");
                    pendingWsl_ = std::move(report);
                    hasPendingWslActionMessage_ = true;
                    PostMessageW(hwnd_, WM_APP_WSL_DONE, 0, 0);
                });
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return true;
        case HitKind::WslCompactVhdx:
            RunWslCompactInteractive();
            return true;
        default:
            return false;
    }
}

void MainWindow::DrawWslHeader(float w, float centerLeft, float centerRight) {
    if (wslBusy_) {
        DrawTextLine(sysclean::i18n::Text(L"正在与 WSL2 发行版通信..."), D2D1::RectF(centerLeft, 24.0f, centerRight, 48.0f), fmtTitle_, palette_.textPrimary);
        D2D1_RECT_F track = D2D1::RectF(centerLeft, 68.0f, centerRight, 76.0f);
        FillRounded(track, 4.0f, palette_.trackBg);
        FillRounded(D2D1::RectF(track.left, track.top, track.left + (track.right - track.left) * 0.55f, track.bottom), 4.0f, palette_.accent);
    } else if (selectedWslDistroIdx_ >= 0 && selectedWslDistroIdx_ < static_cast<int>(wslReport_.distros.size())) {
        const auto& d = wslReport_.distros[selectedWslDistroIdx_];
        std::wstring hero = sysclean::i18n::Text(L"虚胖可回收 ") + FormatBytes(d.reclaimableVhdxBytes);
        DrawTextLine(hero, D2D1::RectF(centerLeft, 18.0f, centerRight, 52.0f), fmtHero_,
                     d.reclaimableVhdxBytes > 5ULL * 1024 * 1024 * 1024 ? palette_.moderate : palette_.safe);
        std::wstring sub = d.name + sysclean::i18n::Text(L" · 内部已用 ") + FormatBytes(d.linuxUsedBytes) +
                           sysclean::i18n::Text(L"  /  ext4.vhdx 物理占盘 ") + FormatBytes(d.vhdxBytes);
        DrawTextLine(sub, D2D1::RectF(centerLeft, 55.0f, centerRight, 76.0f), fmtCaption_, palette_.textSecondary);
    } else {
        DrawTextLine(sysclean::i18n::Text(L"WSL 专项管家"), D2D1::RectF(centerLeft, 26.0f, centerRight, 54.0f), fmtTitle_, palette_.textPrimary);
        DrawTextLine(sysclean::i18n::Text(L"未检测到已安装的 WSL 发行版"), D2D1::RectF(centerLeft, 56.0f, centerRight, 76.0f), fmtCaption_, palette_.textMuted);
    }

    D2D1_RECT_F cta = D2D1::RectF(w - 22.0f - 192.0f, 22.0f, w - 22.0f, 62.0f);
    int idx = static_cast<int>(hits_.size());
    hits_.push_back({cta, HitKind::WslRefresh, -1, -1});
    DrawButton(cta, wslBusy_ ? sysclean::i18n::Text(L"通信中...") : sysclean::i18n::Text(L"刷新 WSL 状态"), true, false, hoveredHit_ == idx, fmtCenterBtn_, wslBusy_);
}

void MainWindow::DrawWslSidebar(float h) {
    D2D1_RECT_F sb = D2D1::RectF(0.0f, kHeaderHeight + 1.0f, kSidebarWidth, h - kStatusBarHeight);
    brush_->SetColor(palette_.sidebarBg.ToD2D());
    rt_->FillRectangle(sb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(kSidebarWidth, kHeaderHeight), D2D1::Point2F(kSidebarWidth, h - kStatusBarHeight), brush_, 1.0f);

    float y = kHeaderHeight + 16.0f;
    DrawTextLine(sysclean::i18n::Text(L"已安装发行版"), D2D1::RectF(16.0f, y, kSidebarWidth - 16.0f, y + 20.0f), fmtBodyBold_, palette_.textPrimary);
    y += 28.0f;

    for (size_t i = 0; i < wslReport_.distros.size(); ++i) {
        const auto& d = wslReport_.distros[i];
        D2D1_RECT_F card = D2D1::RectF(12.0f, y, kSidebarWidth - 12.0f, y + 54.0f);
        bool active = (static_cast<int>(i) == selectedWslDistroIdx_);
        int idx = static_cast<int>(hits_.size());
        hits_.push_back({card, HitKind::WslSelectDistro, static_cast<int>(i), -1});
        FillRounded(card, 8.0f, active ? palette_.cardActiveBg : (hoveredHit_ == idx ? palette_.cardHoverBg : palette_.cardBg));
        StrokeRounded(card, 8.0f, active ? palette_.accent : palette_.border, 1.0f);
        DrawTextLine(d.name + L" · WSL" + std::to_wstring(d.version), D2D1::RectF(card.left + 12, card.top + 6, card.right - 64, card.top + 26),
                     fmtBodyBold_, palette_.textPrimary);
        DrawTextLine(d.isRunning ? sysclean::i18n::Text(L"运行中") : sysclean::i18n::Text(L"已休眠"), D2D1::RectF(card.right - 62, card.top + 6, card.right - 10, card.top + 26),
                     fmtCaption_, d.isRunning ? palette_.safe : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
        DrawTextLine(sysclean::i18n::Text(L"内部 ") + FormatBytes(d.linuxUsedBytes) + sysclean::i18n::Text(L" / 物理 ") + FormatBytes(d.vhdxBytes),
                     D2D1::RectF(card.left + 12, card.top + 28, card.right - 12, card.top + 46), fmtCaption_, palette_.textMuted);
        y += 60.0f;
    }

    y += 12.0f;
    struct SubSpec { WslSubMode m; const wchar_t* title; };
    const SubSpec specs[3] = {
        {WslSubMode::Params, sysclean::i18n::Text(L"启动参数可视化调优")},
        {WslSubMode::Services, sysclean::i18n::Text(L"内部启动项与服务")},
        {WslSubMode::CleanupCompact, sysclean::i18n::Text(L"内部清理与虚拟盘压缩")}
    };
    for (int i = 0; i < 3; ++i) {
        D2D1_RECT_F card = D2D1::RectF(12.0f, y, kSidebarWidth - 12.0f, y + 44.0f);
        bool active = (wslSub_ == specs[i].m);
        int idx = static_cast<int>(hits_.size());
        hits_.push_back({card, HitKind::WslSubTab, static_cast<int>(specs[i].m), -1});
        FillRounded(card, 8.0f, active ? palette_.cardActiveBg : (hoveredHit_ == idx ? palette_.cardHoverBg : palette_.cardBg));
        if (active) FillRounded(D2D1::RectF(card.left + 2, card.top + 9, card.left + 5.5f, card.bottom - 9), 2.0f, palette_.accent);
        DrawTextLine(specs[i].title, D2D1::RectF(card.left + 16, card.top, card.right - 12, card.bottom), fmtBodyBold_, palette_.textPrimary);
        y += 50.0f;
    }

    y += 12.0f;
    D2D1_RECT_F cmpBtn = D2D1::RectF(16.0f, y, kSidebarWidth - 16.0f, y + 38.0f);
    int cIdx = static_cast<int>(hits_.size());
    if (!wslBusy_ && selectedWslDistroIdx_ >= 0 && selectedWslDistroIdx_ < static_cast<int>(wslReport_.distros.size())) hits_.push_back({cmpBtn, HitKind::WslCompactVhdx, -1, -1});
    DrawButton(cmpBtn, sysclean::i18n::Text(L"压缩回收 .vhdx 虚胖空间"), true, false, hoveredHit_ == cIdx, fmtBodyBold_, wslBusy_ || selectedWslDistroIdx_ < 0 || selectedWslDistroIdx_ >= static_cast<int>(wslReport_.distros.size()));
}

void MainWindow::DrawWslInspector(float w, float h) {
    float left = kSidebarWidth + 1.0f;
    float top = kHeaderHeight + 1.0f;
    float bottom = h - kStatusBarHeight;

    D2D1_RECT_F tb = D2D1::RectF(left, top, w, top + kToolbarHeight);
    brush_->SetColor(palette_.windowBg.ToD2D());
    rt_->FillRectangle(tb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(left, tb.bottom), D2D1::Point2F(w, tb.bottom), brush_, 1.0f);

    const wchar_t* title = (wslSub_ == WslSubMode::Params) ? sysclean::i18n::Text(L".wslconfig 全局 VM 参数与 /etc/wsl.conf 发行版参数") :
                           (wslSub_ == WslSubMode::Services) ? sysclean::i18n::Text(L"WSL systemd 启动项（区分用户手动与系统默认 · 点击任意条目展开单元详情）") :
                           sysclean::i18n::Text(L"Linux 内部空间垃圾清理（远程 IDE 旧版 / APT / 日志 / 开发缓存）");
    DrawTextLine(title, D2D1::RectF(left + 20, tb.top, w - 180, tb.bottom), fmtTitle_, palette_.textPrimary);

    if (wslSub_ == WslSubMode::CleanupCompact) {
        uint64_t selBytes = 0;
        for (const auto& c : wslReport_.cleanItems) if (c.selected) selBytes += c.sizeBytes;
        D2D1_RECT_F cb = D2D1::RectF(w - 170, tb.top + 11, w - 18, tb.bottom - 11);
        int ci = static_cast<int>(hits_.size());
        if (!wslBusy_ && selectedWslDistroIdx_ >= 0 && selBytes > 0) hits_.push_back({cb, HitKind::WslRunClean, -1, -1});
        DrawButton(cb, (sysclean::i18n::Text(L"清理选中 (") + FormatBytes(selBytes) + L")").c_str(), true, false, hoveredHit_ == ci, fmtBadge_, wslBusy_ || selectedWslDistroIdx_ < 0 || selBytes == 0);
    }

    D2D1_RECT_F view = D2D1::RectF(left, tb.bottom, w, bottom);
    rt_->PushAxisAlignedClip(view, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    float padX = 20.0f;
    float cardW = (w - left) - padX * 2.0f - 8.0f;
    float startY = view.top + 14.0f;
    float y = startY - wslScroll_;

    if (wslSub_ == WslSubMode::Params) {
        auto drawToggleRow = [&](const wchar_t* label, const wchar_t* desc, bool val, HitKind kind, int idx) {
            D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 48.0f);
            if (row.bottom >= view.top - 16.0f && row.top <= view.bottom + 16.0f) {
                FillRounded(row, 8.0f, palette_.cardBg);
                StrokeRounded(row, 8.0f, palette_.border, 1.0f);
                DrawTextLine(label, D2D1::RectF(row.left + 14, row.top + 6, row.right - 120, row.top + 25), fmtBodyBold_, palette_.textPrimary);
                DrawTextLine(desc, D2D1::RectF(row.left + 14, row.top + 26, row.right - 120, row.top + 43), fmtCaption_, palette_.textMuted);
                D2D1_RECT_F btn = D2D1::RectF(row.right - 96, row.top + 12, row.right - 14, row.bottom - 12);
                int bi = PushClippedHit(btn, view, kind, idx, -1);
                DrawButton(btn, val ? sysclean::i18n::Text(L"已开启") : sysclean::i18n::Text(L"已关闭"), val, false, bi >= 0 && hoveredHit_ == bi, fmtBadge_);
            }
            y += 54.0f;
        };
        auto drawCycleRow = [&](const wchar_t* label, const wchar_t* desc, const std::wstring& val, HitKind kind) {
            D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 48.0f);
            if (row.bottom >= view.top - 16.0f && row.top <= view.bottom + 16.0f) {
                FillRounded(row, 8.0f, palette_.cardBg);
                StrokeRounded(row, 8.0f, palette_.border, 1.0f);
                DrawTextLine(label, D2D1::RectF(row.left + 14, row.top + 6, row.right - 130, row.top + 25), fmtBodyBold_, palette_.textPrimary);
                DrawTextLine(desc, D2D1::RectF(row.left + 14, row.top + 26, row.right - 130, row.top + 43), fmtCaption_, palette_.textMuted);
                D2D1_RECT_F btn = D2D1::RectF(row.right - 114, row.top + 12, row.right - 14, row.bottom - 12);
                int bi = PushClippedHit(btn, view, kind, 0, -1);
                DrawButton(btn, val.empty() ? sysclean::i18n::Text(L"默认 (点击切换)") : val.c_str(), false, false, bi >= 0 && hoveredHit_ == bi, fmtBadge_);
            }
            y += 54.0f;
        };

        DrawTextLine(sysclean::i18n::Text(L"Windows 全局虚拟机配置 (%USERPROFILE%\\.wslconfig)"), D2D1::RectF(left + padX, y, left + padX + cardW - 140, y + 26), fmtBodyBold_, palette_.accent);
        D2D1_RECT_F saveG = D2D1::RectF(left + padX + cardW - 128, y, left + padX + cardW, y + 26);
        int sgIdx = PushClippedHit(saveG, view, HitKind::WslSaveGlobal, -1, -1);
        DrawButton(saveG, sysclean::i18n::Text(L"保存 .wslconfig"), true, false, sgIdx >= 0 && hoveredHit_ == sgIdx, fmtBadge_);
        y += 34.0f;

        drawCycleRow(sysclean::i18n::Text(L"memory (最大内存上限)"), sysclean::i18n::Text(L"限制 vmmemWSL 占用宿主机内存总量"), wslReport_.globalConfig.memory, HitKind::WslCycleMemory);
        drawCycleRow(sysclean::i18n::Text(L"autoMemoryReclaim (自动内存回收)"), sysclean::i18n::Text(L"gradual/dropCache 自动将闲置页缓存归还 Windows"), wslReport_.globalConfig.autoMemoryReclaim, HitKind::WslCycleAutoReclaim);
        drawCycleRow(sysclean::i18n::Text(L"networkingMode (网络模式)"), sysclean::i18n::Text(L"mirrored 可彻底改善代理/VPN/局域网连通性"), wslReport_.globalConfig.networkingMode, HitKind::WslCycleNetMode);
        drawToggleRow(sysclean::i18n::Text(L"sparseVhd (稀疏虚拟盘)"), sysclean::i18n::Text(L"实验特性：允许 ext4.vhdx 随删除自动向宿主机释放空间"), wslReport_.globalConfig.sparseVhd, HitKind::WslToggleGlobalBool, 0);
        drawToggleRow(sysclean::i18n::Text(L"dnsTunneling (DNS 隧道)"), sysclean::i18n::Text(L"改善代理与公司 VPN 下 WSL 域名解析失败"), wslReport_.globalConfig.dnsTunneling, HitKind::WslToggleGlobalBool, 1);
        drawToggleRow(sysclean::i18n::Text(L"autoProxy (自动继承 Windows 代理)"), sysclean::i18n::Text(L"同步宿主机系统代理设置到 Linux 环境"), wslReport_.globalConfig.autoProxy, HitKind::WslToggleGlobalBool, 2);
        y += 10.0f;

        DrawTextLine(sysclean::i18n::Text(L"发行版内部配置 (/etc/wsl.conf)"), D2D1::RectF(left + padX, y, left + padX + cardW - 140, y + 26), fmtBodyBold_, palette_.accent);
        D2D1_RECT_F saveC = D2D1::RectF(left + padX + cardW - 128, y, left + padX + cardW, y + 26);
        int scIdx = PushClippedHit(saveC, view, HitKind::WslSaveConf, -1, -1);
        DrawButton(saveC, sysclean::i18n::Text(L"保存 wsl.conf"), true, false, scIdx >= 0 && hoveredHit_ == scIdx, fmtBadge_);
        y += 34.0f;

        drawToggleRow(sysclean::i18n::Text(L"boot.systemd (启用 systemd)"), sysclean::i18n::Text(L"允许管理服务单元（Docker/SSH 等）"), wslReport_.distroConf.bootSystemd, HitKind::WslToggleConfBool, 0);
        drawToggleRow(sysclean::i18n::Text(L"interop.appendWindowsPath (混入 Win PATH)"), sysclean::i18n::Text(L"关闭可大幅加快 Bash/Zsh 命令与 Tab 补全响应速度"), wslReport_.distroConf.appendWindowsPath, HitKind::WslToggleConfBool, 1);
        drawToggleRow(sysclean::i18n::Text(L"interop.enabled (Windows 互操作)"), sysclean::i18n::Text(L"允许在 Linux 中直接运行 .exe 程序"), wslReport_.distroConf.interopEnabled, HitKind::WslToggleConfBool, 2);
        drawToggleRow(sysclean::i18n::Text(L"automount.enabled (自动挂载盘符)"), sysclean::i18n::Text(L"自动挂载 /mnt/c, /mnt/d 等本地磁盘"), wslReport_.distroConf.automountEnabled, HitKind::WslToggleConfBool, 3);
    } else if (wslSub_ == WslSubMode::Services) {
        std::vector<size_t> customIdxs;
        std::vector<size_t> defaultIdxs;
        for (size_t i = 0; i < wslReport_.services.size(); ++i) {
            if (wslReport_.services[i].isUserCustom) customIdxs.push_back(i);
            else defaultIdxs.push_back(i);
        }

        auto drawSectionHeader = [&](int secIdx, const std::wstring& label, const std::wstring& rightMeta, const Color& accentCol) {
            D2D1_RECT_F sec = D2D1::RectF(left + padX, y, left + padX + cardW, y + kCategorySectionHeight);
            if (sec.bottom >= view.top - 16 && sec.top <= view.bottom + 16) {
                FillRounded(sec, 8.0f, palette_.sidebarBg);
                StrokeRounded(sec, 8.0f, palette_.divider, 1.0f);
                FillRounded(D2D1::RectF(sec.left + 1.0f, sec.top + 9.0f, sec.left + 4.5f, sec.bottom - 9.0f), 2.0f, accentCol);
                int shIdx = PushClippedHit(sec, view, HitKind::WslToggleServiceSection, secIdx, -1);
                if (shIdx >= 0 && hoveredHit_ == shIdx) FillRounded(sec, 8.0f, palette_.cardHoverBg);
                DrawTextLine(wslSectionCollapsed_[secIdx] ? L"▸" : L"▾",
                             D2D1::RectF(sec.left + 12, sec.top, sec.left + 30, sec.bottom),
                             fmtCenterBtn_, accentCol, DWRITE_TEXT_ALIGNMENT_CENTER);
                DrawTextLine(label, D2D1::RectF(sec.left + 32, sec.top, sec.right - 220, sec.bottom), fmtTitle_, palette_.textPrimary);
                DrawTextLine(rightMeta, D2D1::RectF(sec.right - 220, sec.top, sec.right - 16, sec.bottom),
                             fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
            }
            y += kCategorySectionHeight + 8.0f;
        };

        auto drawServiceCard = [&](size_t i) {
            const auto& s = wslReport_.services[i];
            float hdrH = 52.0f;
            float drawerH = s.expanded ? 74.0f : 0.0f;
            float totalH = hdrH + drawerH;
            D2D1_RECT_F card = D2D1::RectF(left + padX, y, left + padX + cardW, y + totalH);
            if (card.bottom >= view.top - 16 && card.top <= view.bottom + 16) {
                FillRounded(card, 8.0f, palette_.cardBg);
                Color borderCol = s.isUserCustom ? palette_.accent
                                                 : (s.recommendedDisable && s.isEnabled ? palette_.moderate : palette_.border);
                StrokeRounded(card, 8.0f, borderCol, s.isUserCustom ? 1.15f : 1.0f);

                D2D1_RECT_F hdr = D2D1::RectF(card.left, card.top, card.right, card.top + hdrH);
                int exIdx = PushClippedHit(hdr, view, HitKind::WslExpandService, static_cast<int>(i), -1);
                if (exIdx >= 0 && hoveredHit_ == exIdx) FillRounded(hdr, 8.0f, palette_.cardHoverBg);

                DrawTextLine(s.expanded ? L"▾" : L"▸",
                             D2D1::RectF(hdr.left + 10, hdr.top, hdr.left + 26, hdr.bottom),
                             fmtCenterBtn_, s.isUserCustom ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);

                DrawTextLine(s.unitName, D2D1::RectF(hdr.left + 30, hdr.top + 6, std::max(hdr.left + 180.0f, hdr.right - 340.0f), hdr.top + 26),
                             fmtBodyBold_, palette_.textPrimary);
                std::wstring descLine = s.description.empty() ? s.unitFilePath : s.description;
                DrawTextLine(descLine, D2D1::RectF(hdr.left + 30, hdr.top + 27, hdr.right - 108, hdr.top + 46),
                             fmtCaption_, palette_.textMuted);

                float px = hdr.right - 104.0f;
                if (s.isRunning) DrawPillBadge(px, hdr.top + 16, sysclean::i18n::Text(L"运行中"), palette_.safe, palette_.safeSoft, false);
                if (s.isUserCustom) {
                    if (s.scope == WslUnitScope::User) {
                        std::wstring ulbl = s.linuxUser.empty() ? sysclean::i18n::Text(L"用户级") : (sysclean::i18n::Text(L"用户级 (") + s.linuxUser + L")");
                        DrawPillBadge(px, hdr.top + 16, ulbl.c_str(), palette_.safe, palette_.safeSoft, false);
                    } else {
                        DrawPillBadge(px, hdr.top + 16, sysclean::i18n::Text(L"系统级"), palette_.moderate, palette_.moderateSoft, false);
                    }
                    DrawPillBadge(px, hdr.top + 16, sysclean::i18n::Text(L"用户手动"), palette_.accent, palette_.accentSoft, false);
                } else {
                    if (s.recommendedDisable) DrawPillBadge(px, hdr.top + 16, sysclean::i18n::Text(L"建议禁用"), palette_.moderate, palette_.moderateSoft, false);
                    if (s.bootMillis >= 100.0) {
                        wchar_t tb2[32] = {};
                        swprintf(tb2, 32, L"%.1fs", s.bootMillis / 1000.0);
                        DrawPillBadge(px, hdr.top + 16, tb2, palette_.textSecondary, palette_.lockedSoft, false);
                    }
                    DrawPillBadge(px, hdr.top + 16, sysclean::i18n::Text(L"系统默认"), palette_.textSecondary, palette_.lockedSoft, false);
                }

                bool isStatic = (s.enableState == L"static");
                D2D1_RECT_F tg = D2D1::RectF(hdr.right - 92, hdr.top + 12, hdr.right - 14, hdr.bottom - 12);
                int ti = -1;
                if (!isStatic) ti = PushClippedHit(tg, view, HitKind::WslToggleService, static_cast<int>(i), -1);
                DrawButton(tg, isStatic ? sysclean::i18n::Text(L"静态触发") : (s.isEnabled ? sysclean::i18n::Text(L"已启用") : sysclean::i18n::Text(L"已禁用")),
                           !isStatic && s.isEnabled, false, ti >= 0 && hoveredHit_ == ti, fmtBadge_, isStatic);

                if (s.expanded) {
                    brush_->SetColor(palette_.divider.ToD2D());
                    rt_->DrawLine(D2D1::Point2F(card.left + 12, hdr.bottom), D2D1::Point2F(card.right - 12, hdr.bottom), brush_, 1.0f);
                    D2D1_RECT_F drw = D2D1::RectF(card.left + 12, hdr.bottom + 6, card.right - 12, card.bottom - 6);
                    FillRounded(drw, 6.0f, palette_.itemRowBg);
                    std::wstring fpLine = sysclean::i18n::Text(L"单元文件: ") + (s.unitFilePath.empty() ? std::wstring(sysclean::i18n::Text(L"(未提供)")) : s.unitFilePath);
                    std::wstring stText = s.activeSubState.empty() ? (s.isRunning ? L"active (running)" : L"inactive") : s.activeSubState;
                    std::wstring scopeText = (s.scope == WslUnitScope::User)
                                                 ? (L"systemd --user (" + (s.linuxUser.empty() ? L"user" : s.linuxUser) + L")")
                                                 : L"systemd (system)";
                    std::wstring metaLine = sysclean::i18n::Text(L"状态: ") + stText + sysclean::i18n::Text(L"  ·  自启策略: ") + s.enableState + sysclean::i18n::Text(L"  ·  作用域: ") + scopeText;
                    if (s.bootMillis >= 10.0) {
                        wchar_t bt[32] = {};
                        swprintf(bt, 32, sysclean::i18n::Text(L"  ·  启动耗时: %.2fs"), s.bootMillis / 1000.0);
                        metaLine += bt;
                    }
                    std::wstring exLine = sysclean::i18n::Text(L"启动命令: ") + (s.execStart.empty() ? std::wstring(sysclean::i18n::Text(L"(timer 或无 ExecStart)")) : s.execStart);
                    DrawTextLine(fpLine, D2D1::RectF(drw.left + 10, drw.top + 4, drw.right - 10, drw.top + 22), fmtMono_, palette_.textPrimary);
                    DrawTextLine(metaLine, D2D1::RectF(drw.left + 10, drw.top + 23, drw.right - 10, drw.top + 40), fmtCaption_, palette_.textSecondary);
                    DrawTextLine(exLine, D2D1::RectF(drw.left + 10, drw.top + 41, drw.right - 10, drw.top + 59), fmtMono_, palette_.textMuted);
                }
            }
            y += totalH + 6.0f;
        };

        // Section 0: User-added custom systemd units
        size_t customRunning = 0;
        for (size_t i : customIdxs) if (wslReport_.services[i].isRunning) ++customRunning;
        std::wstring customMeta = sysclean::i18n::Text(L"共 ") + std::to_wstring(customIdxs.size()) + sysclean::i18n::Text(L" 项 · ") +
                                  std::to_wstring(customRunning) + sysclean::i18n::Text(L" 运行中");
        drawSectionHeader(0, sysclean::i18n::Text(L"用户手动添加的 systemd 启动项"), customMeta, palette_.accent);
        if (!wslSectionCollapsed_[0]) {
            if (customIdxs.empty()) {
                DrawTextLine(sysclean::i18n::Text(L"未检测到用户手动添加的 systemd 单元（/etc/systemd/system 或 ~/.config/systemd/user）"),
                             D2D1::RectF(left + padX + 12, y, left + padX + cardW - 12, y + 26), fmtCaption_, palette_.textMuted);
                y += 32.0f;
            } else {
                for (size_t i : customIdxs) drawServiceCard(i);
            }
            y += 8.0f;
        }

        // Section 1: System default systemd units
        size_t recDisable = 0;
        for (size_t i : defaultIdxs) if (wslReport_.services[i].recommendedDisable) ++recDisable;
        std::wstring defMeta = sysclean::i18n::Text(L"共 ") + std::to_wstring(defaultIdxs.size()) + sysclean::i18n::Text(L" 项 · ") +
                               std::to_wstring(recDisable) + sysclean::i18n::Text(L" 项可精简");
        drawSectionHeader(1, sysclean::i18n::Text(L"系统默认 systemd 服务"), defMeta, palette_.textSecondary);
        if (!wslSectionCollapsed_[1]) {
            for (size_t i : defaultIdxs) drawServiceCard(i);
            y += 8.0f;
        }

        // Section 2: cron / rc.local boot entries
        if (!wslReport_.extraBootEntries.empty()) {
            std::wstring bootMeta = sysclean::i18n::Text(L"共 ") + std::to_wstring(wslReport_.extraBootEntries.size()) + sysclean::i18n::Text(L" 项");
            drawSectionHeader(2, sysclean::i18n::Text(L"计划任务与启动脚本 (cron / rc.local)"), bootMeta, palette_.moderate);
            if (!wslSectionCollapsed_[2]) {
                for (const auto& entry : wslReport_.extraBootEntries) {
                    D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 34.0f);
                    if (row.bottom >= view.top - 16 && row.top <= view.bottom + 16) {
                        FillRounded(row, 6.0f, palette_.cardBg);
                        StrokeRounded(row, 6.0f, palette_.border, 1.0f);
                        DrawTextLine(entry, D2D1::RectF(row.left + 12, row.top, row.right - 12, row.bottom), fmtMono_, palette_.textPrimary);
                    }
                    y += 40.0f;
                }
            }
        }
    } else {
        for (size_t i = 0; i < wslReport_.cleanItems.size(); ++i) {
            const auto& c = wslReport_.cleanItems[i];
            D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 54.0f);
            if (row.bottom >= view.top - 16 && row.top <= view.bottom + 16) {
                FillRounded(row, 8.0f, palette_.cardBg);
                StrokeRounded(row, 8.0f, palette_.border, 1.0f);
                D2D1_RECT_F cb = D2D1::RectF(row.left + 12, row.top + 18, row.left + 30, row.top + 36);
                int ci = PushClippedHit(cb, view, HitKind::WslToggleCleanItem, static_cast<int>(i), -1);
                DrawCheckbox(cb, c.selected ? 2 : 0, false, ci >= 0 && hoveredHit_ == ci);
                DrawTextLine(c.category + L"  ·  " + c.pathOrTarget, D2D1::RectF(row.left + 42, row.top + 7, row.right - 110, row.top + 27), fmtMono_, palette_.textPrimary);
                DrawTextLine(c.detail, D2D1::RectF(row.left + 42, row.top + 28, row.right - 110, row.top + 46), fmtCaption_, palette_.textMuted);
                DrawTextLine(FormatBytes(c.sizeBytes), D2D1::RectF(row.right - 108, row.top, row.right - 14, row.bottom),
                             fmtRightBody_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_TRAILING);
            }
            y += 60.0f;
        }
        if (wslReport_.cleanItems.empty()) {
            DrawTextLine(sysclean::i18n::Text(L"WSL 内部非常干净，未发现旧 IDE 服务端或大额缓存"), D2D1::RectF(view.left + 20, view.top + 120, view.right - 20, view.top + 160),
                         fmtTitle_, palette_.safe, DWRITE_TEXT_ALIGNMENT_CENTER);
        }
    }

    wslContentH_ = (y + wslScroll_) - startY;
    float viewH = view.bottom - view.top;
    if (wslContentH_ > viewH) {
        float ratio = viewH / wslContentH_;
        float thumbH = std::max(32.0f, viewH * ratio);
        float maxScroll = wslContentH_ - viewH + 28.0f;
        float posRatio = maxScroll > 0.0f ? (wslScroll_ / maxScroll) : 0.0f;
        float ty = view.top + (viewH - thumbH) * std::clamp(posRatio, 0.0f, 1.0f);
        FillRounded(D2D1::RectF(w - 10.0f, ty + 2.0f, w - 4.0f, ty + thumbH - 2.0f), 3.0f, palette_.scrollThumb);
    }
    rt_->PopAxisAlignedClip();
}

} // namespace sysclean::ui
