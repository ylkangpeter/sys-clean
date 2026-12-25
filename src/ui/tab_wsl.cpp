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
    wslStatus_ = L"正在读取 WSL 发行版、虚拟盘占盘、.wslconfig / wsl.conf、systemd 服务与 Linux 垃圾...";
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
    if (wslBusy_ || wslReport_.distros.empty()) return;
    int idx = std::clamp(selectedWslDistroIdx_, 0, static_cast<int>(wslReport_.distros.size()) - 1);
    const auto distro = wslReport_.distros[idx];

    std::wstring msg = L"即将对 WSL 发行版「" + distro.name + L"」执行物理空间回收：\n\n"
                       L"• 当前虚拟盘大小：" + FormatBytes(distro.vhdxBytes) + L"\n"
                       L"• Linux 内部已用：" + FormatBytes(distro.linuxUsedBytes) + L"\n"
                       L"• 预计可回收空间：约 " + FormatBytes(distro.reclaimableVhdxBytes) + L"\n\n"
                       L"注意：压缩过程中需要执行 wsl --shutdown 暂时关闭所有 WSL 终端。\n"
                       L"请先保存 Linux 内未保存的工作，是否继续？";
    if (MessageBoxW(hwnd_, msg.c_str(), L"SysClean — WSL ext4.vhdx 一键压缩", MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES) {
        return;
    }

    wslBusy_ = true;
    wslStatus_ = L"正在准备压缩 " + distro.vhdxPath + L"...";
    InvalidateRect(hwnd_, nullptr, FALSE);

    if (wslWorker_.joinable()) wslWorker_.join();
    wslWorker_ = std::thread([this, distro]() {
        auto res = CompactWslVhdx(distro, wslCancel_, [this](const std::wstring& st) {
            wslStatus_ = st;
            InvalidateRect(hwnd_, nullptr, FALSE);
        });
        pendingWsl_ = GatherWslInfoReport(distro.name, wslCancel_);
        wslStatus_ = res.message;
        PostMessageW(hwnd_, WM_APP_WSL_DONE, 0, 0);
    });
}

bool MainWindow::HandleWslClick(const HitRect& hit) {
    std::wstring curDistro = wslReport_.distros.empty() ? L"" : wslReport_.distros[std::clamp(selectedWslDistroIdx_, 0, static_cast<int>(wslReport_.distros.size()) - 1)].name;
    switch (hit.kind) {
        case HitKind::WslRefresh:
            StartWslRefresh();
            return true;
        case HitKind::WslSelectDistro:
            selectedWslDistroIdx_ = hit.indexA;
            StartWslRefresh();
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
            if (SaveGlobalWslConfig(wslReport_.globalConfig, err)) wslStatus_ = L"已保存 .wslconfig（自动备份 .bak，重启 WSL 后生效）";
            else wslStatus_ = err;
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
                if (SaveDistroWslConf(curDistro, wslReport_.distroConf, err)) wslStatus_ = L"已保存 /etc/wsl.conf (LF 换行 + .bak 备份，重启 WSL 后生效)";
                else wslStatus_ = err;
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return true;
        case HitKind::WslToggleService:
            if (!curDistro.empty() && hit.indexA >= 0 && hit.indexA < static_cast<int>(wslReport_.services.size())) {
                auto& s = wslReport_.services[hit.indexA];
                std::wstring err;
                if (SetWslServiceEnabled(curDistro, s.unitName, !s.isEnabled, err)) {
                    s.isEnabled = !s.isEnabled;
                    s.isRunning = s.isEnabled;
                    wslStatus_ = (s.isEnabled ? L"已启用 WSL 服务: " : L"已禁用 WSL 服务: ") + s.unitName;
                } else {
                    wslStatus_ = err;
                }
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
                std::wstring notes;
                uint64_t freed = CleanWslGarbage(curDistro, wslReport_.cleanItems, wslCancel_, notes);
                wslReport_.cleanItems.erase(
                    std::remove_if(wslReport_.cleanItems.begin(), wslReport_.cleanItems.end(), [](const WslCleanItem& c) { return c.cleaned; }),
                    wslReport_.cleanItems.end());
                wslStatus_ = L"WSL 内部清理完成，逻辑释放 " + FormatBytes(freed) + L"（点击左侧压缩回收 .vhdx 可退回宿主机）";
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
        DrawTextLine(L"正在与 WSL2 发行版通信...", D2D1::RectF(centerLeft, 24.0f, centerRight, 48.0f), fmtTitle_, palette_.textPrimary);
        D2D1_RECT_F track = D2D1::RectF(centerLeft, 68.0f, centerRight, 76.0f);
        FillRounded(track, 4.0f, palette_.trackBg);
        FillRounded(D2D1::RectF(track.left, track.top, track.left + (track.right - track.left) * 0.55f, track.bottom), 4.0f, palette_.accent);
    } else if (!wslReport_.distros.empty()) {
        const auto& d = wslReport_.distros[std::clamp(selectedWslDistroIdx_, 0, static_cast<int>(wslReport_.distros.size()) - 1)];
        std::wstring hero = L"虚胖可回收 " + FormatBytes(d.reclaimableVhdxBytes);
        DrawTextLine(hero, D2D1::RectF(centerLeft, 18.0f, centerRight, 52.0f), fmtHero_,
                     d.reclaimableVhdxBytes > 5ULL * 1024 * 1024 * 1024 ? palette_.moderate : palette_.safe);
        std::wstring sub = d.name + L" · 内部已用 " + FormatBytes(d.linuxUsedBytes) +
                           L"  /  ext4.vhdx 物理占盘 " + FormatBytes(d.vhdxBytes);
        DrawTextLine(sub, D2D1::RectF(centerLeft, 55.0f, centerRight, 76.0f), fmtCaption_, palette_.textSecondary);
    } else {
        DrawTextLine(L"WSL 专项管家", D2D1::RectF(centerLeft, 26.0f, centerRight, 54.0f), fmtTitle_, palette_.textPrimary);
        DrawTextLine(L"未检测到已安装的 WSL 发行版", D2D1::RectF(centerLeft, 56.0f, centerRight, 76.0f), fmtCaption_, palette_.textMuted);
    }

    D2D1_RECT_F cta = D2D1::RectF(w - 22.0f - 192.0f, 22.0f, w - 22.0f, 62.0f);
    int idx = static_cast<int>(hits_.size());
    hits_.push_back({cta, HitKind::WslRefresh, -1, -1});
    DrawButton(cta, wslBusy_ ? L"通信中..." : L"刷新 WSL 状态", true, false, hoveredHit_ == idx, fmtCenterBtn_, wslBusy_);
}

void MainWindow::DrawWslSidebar(float h) {
    D2D1_RECT_F sb = D2D1::RectF(0.0f, kHeaderHeight + 1.0f, kSidebarWidth, h - kStatusBarHeight);
    brush_->SetColor(palette_.sidebarBg.ToD2D());
    rt_->FillRectangle(sb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(kSidebarWidth, kHeaderHeight), D2D1::Point2F(kSidebarWidth, h - kStatusBarHeight), brush_, 1.0f);

    float y = kHeaderHeight + 16.0f;
    DrawTextLine(L"已安装发行版", D2D1::RectF(16.0f, y, kSidebarWidth - 16.0f, y + 20.0f), fmtBodyBold_, palette_.textPrimary);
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
        DrawTextLine(d.isRunning ? L"运行中" : L"已休眠", D2D1::RectF(card.right - 62, card.top + 6, card.right - 10, card.top + 26),
                     fmtCaption_, d.isRunning ? palette_.safe : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
        DrawTextLine(L"内部 " + FormatBytes(d.linuxUsedBytes) + L" / 物理 " + FormatBytes(d.vhdxBytes),
                     D2D1::RectF(card.left + 12, card.top + 28, card.right - 12, card.top + 46), fmtCaption_, palette_.textMuted);
        y += 60.0f;
    }

    y += 12.0f;
    struct SubSpec { WslSubMode m; const wchar_t* title; };
    const SubSpec specs[3] = {
        {WslSubMode::Params, L"启动参数可视化调优"},
        {WslSubMode::Services, L"内部启动项与服务"},
        {WslSubMode::CleanupCompact, L"内部清理与虚拟盘压缩"}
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
    if (!wslBusy_ && !wslReport_.distros.empty()) hits_.push_back({cmpBtn, HitKind::WslCompactVhdx, -1, -1});
    DrawButton(cmpBtn, L"压缩回收 .vhdx 虚胖空间", true, false, hoveredHit_ == cIdx, fmtBodyBold_, wslBusy_ || wslReport_.distros.empty());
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

    const wchar_t* title = (wslSub_ == WslSubMode::Params) ? L".wslconfig 全局 VM 参数与 /etc/wsl.conf 发行版参数" :
                           (wslSub_ == WslSubMode::Services) ? L"systemd 启动服务与开机耗时排行 (systemd-analyze blame)" :
                           L"Linux 内部空间垃圾清理（远程 IDE 旧版 / APT / 日志 / 开发缓存）";
    DrawTextLine(title, D2D1::RectF(left + 20, tb.top, w - 180, tb.bottom), fmtTitle_, palette_.textPrimary);

    if (wslSub_ == WslSubMode::CleanupCompact) {
        uint64_t selBytes = 0;
        for (const auto& c : wslReport_.cleanItems) if (c.selected) selBytes += c.sizeBytes;
        D2D1_RECT_F cb = D2D1::RectF(w - 170, tb.top + 11, w - 18, tb.bottom - 11);
        int ci = static_cast<int>(hits_.size());
        if (selBytes > 0) hits_.push_back({cb, HitKind::WslRunClean, -1, -1});
        DrawButton(cb, (L"清理选中 (" + FormatBytes(selBytes) + L")").c_str(), true, false, hoveredHit_ == ci, fmtBadge_, selBytes == 0);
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
            FillRounded(row, 8.0f, palette_.cardBg);
            StrokeRounded(row, 8.0f, palette_.border, 1.0f);
            DrawTextLine(label, D2D1::RectF(row.left + 14, row.top + 6, row.right - 120, row.top + 25), fmtBodyBold_, palette_.textPrimary);
            DrawTextLine(desc, D2D1::RectF(row.left + 14, row.top + 26, row.right - 120, row.top + 43), fmtCaption_, palette_.textMuted);
            D2D1_RECT_F btn = D2D1::RectF(row.right - 96, row.top + 12, row.right - 14, row.bottom - 12);
            int bi = static_cast<int>(hits_.size());
            hits_.push_back({btn, kind, idx, -1});
            DrawButton(btn, val ? L"已开启" : L"已关闭", val, false, hoveredHit_ == bi, fmtBadge_);
            y += 54.0f;
        };
        auto drawCycleRow = [&](const wchar_t* label, const wchar_t* desc, const std::wstring& val, HitKind kind) {
            D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 48.0f);
            FillRounded(row, 8.0f, palette_.cardBg);
            StrokeRounded(row, 8.0f, palette_.border, 1.0f);
            DrawTextLine(label, D2D1::RectF(row.left + 14, row.top + 6, row.right - 130, row.top + 25), fmtBodyBold_, palette_.textPrimary);
            DrawTextLine(desc, D2D1::RectF(row.left + 14, row.top + 26, row.right - 130, row.top + 43), fmtCaption_, palette_.textMuted);
            D2D1_RECT_F btn = D2D1::RectF(row.right - 114, row.top + 12, row.right - 14, row.bottom - 12);
            int bi = static_cast<int>(hits_.size());
            hits_.push_back({btn, kind, 0, -1});
            DrawButton(btn, val.empty() ? L"默认 (点击切换)" : val.c_str(), false, false, hoveredHit_ == bi, fmtBadge_);
            y += 54.0f;
        };

        DrawTextLine(L"Windows 全局虚拟机配置 (%USERPROFILE%\\.wslconfig)", D2D1::RectF(left + padX, y, left + padX + cardW - 140, y + 26), fmtBodyBold_, palette_.accent);
        D2D1_RECT_F saveG = D2D1::RectF(left + padX + cardW - 128, y, left + padX + cardW, y + 26);
        int sgIdx = static_cast<int>(hits_.size()); hits_.push_back({saveG, HitKind::WslSaveGlobal, -1, -1});
        DrawButton(saveG, L"保存 .wslconfig", true, false, hoveredHit_ == sgIdx, fmtBadge_);
        y += 34.0f;

        drawCycleRow(L"memory (最大内存上限)", L"限制 vmmemWSL 占用宿主机内存总量", wslReport_.globalConfig.memory, HitKind::WslCycleMemory);
        drawCycleRow(L"autoMemoryReclaim (自动内存回收)", L"gradual/dropCache 自动将闲置页缓存归还 Windows", wslReport_.globalConfig.autoMemoryReclaim, HitKind::WslCycleAutoReclaim);
        drawCycleRow(L"networkingMode (网络模式)", L"mirrored 可彻底改善代理/VPN/局域网连通性", wslReport_.globalConfig.networkingMode, HitKind::WslCycleNetMode);
        drawToggleRow(L"sparseVhd (稀疏虚拟盘)", L"实验特性：允许 ext4.vhdx 随删除自动向宿主机释放空间", wslReport_.globalConfig.sparseVhd, HitKind::WslToggleGlobalBool, 0);
        drawToggleRow(L"dnsTunneling (DNS 隧道)", L"改善代理与公司 VPN 下 WSL 域名解析失败", wslReport_.globalConfig.dnsTunneling, HitKind::WslToggleGlobalBool, 1);
        drawToggleRow(L"autoProxy (自动继承 Windows 代理)", L"同步宿主机系统代理设置到 Linux 环境", wslReport_.globalConfig.autoProxy, HitKind::WslToggleGlobalBool, 2);
        y += 10.0f;

        DrawTextLine(L"发行版内部配置 (/etc/wsl.conf)", D2D1::RectF(left + padX, y, left + padX + cardW - 140, y + 26), fmtBodyBold_, palette_.accent);
        D2D1_RECT_F saveC = D2D1::RectF(left + padX + cardW - 128, y, left + padX + cardW, y + 26);
        int scIdx = static_cast<int>(hits_.size()); hits_.push_back({saveC, HitKind::WslSaveConf, -1, -1});
        DrawButton(saveC, L"保存 wsl.conf", true, false, hoveredHit_ == scIdx, fmtBadge_);
        y += 34.0f;

        drawToggleRow(L"boot.systemd (启用 systemd)", L"允许管理服务单元（Docker/SSH 等）", wslReport_.distroConf.bootSystemd, HitKind::WslToggleConfBool, 0);
        drawToggleRow(L"interop.appendWindowsPath (混入 Win PATH)", L"关闭可大幅加快 Bash/Zsh 命令与 Tab 补全响应速度", wslReport_.distroConf.appendWindowsPath, HitKind::WslToggleConfBool, 1);
        drawToggleRow(L"interop.enabled (Windows 互操作)", L"允许在 Linux 中直接运行 .exe 程序", wslReport_.distroConf.interopEnabled, HitKind::WslToggleConfBool, 2);
        drawToggleRow(L"automount.enabled (自动挂载盘符)", L"自动挂载 /mnt/c, /mnt/d 等本地磁盘", wslReport_.distroConf.automountEnabled, HitKind::WslToggleConfBool, 3);
    } else if (wslSub_ == WslSubMode::Services) {
        for (size_t i = 0; i < wslReport_.services.size(); ++i) {
            const auto& s = wslReport_.services[i];
            D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 50.0f);
            if (row.bottom >= view.top - 16 && row.top <= view.bottom + 16) {
                FillRounded(row, 8.0f, palette_.cardBg);
                StrokeRounded(row, 8.0f, s.recommendedDisable && s.isEnabled ? palette_.moderate : palette_.border, 1.0f);
                DrawTextLine(s.unitName, D2D1::RectF(row.left + 14, row.top + 6, row.right - 260, row.top + 25), fmtBodyBold_, palette_.textPrimary);
                DrawTextLine(s.description, D2D1::RectF(row.left + 14, row.top + 26, row.right - 260, row.top + 44), fmtCaption_, palette_.textMuted);

                float px = row.right - 108.0f;
                if (s.recommendedDisable) DrawPillBadge(px, row.top + 25, L"建议禁用", palette_.moderate, palette_.moderateSoft, false);
                if (s.bootMillis >= 100.0) {
                    wchar_t tb2[32] = {};
                    swprintf(tb2, 32, L"%.1fs", s.bootMillis / 1000.0);
                    DrawPillBadge(px, row.top + 25, tb2, palette_.textSecondary, palette_.lockedSoft, false);
                }
                D2D1_RECT_F tg = D2D1::RectF(row.right - 92, row.top + 12, row.right - 14, row.bottom - 12);
                int ti = static_cast<int>(hits_.size());
                hits_.push_back({tg, HitKind::WslToggleService, static_cast<int>(i), -1});
                DrawButton(tg, s.isEnabled ? L"已启用" : L"已禁用", s.isEnabled, false, hoveredHit_ == ti, fmtBadge_);
            }
            y += 56.0f;
        }
    } else {
        for (size_t i = 0; i < wslReport_.cleanItems.size(); ++i) {
            const auto& c = wslReport_.cleanItems[i];
            D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 54.0f);
            if (row.bottom >= view.top - 16 && row.top <= view.bottom + 16) {
                FillRounded(row, 8.0f, palette_.cardBg);
                StrokeRounded(row, 8.0f, palette_.border, 1.0f);
                D2D1_RECT_F cb = D2D1::RectF(row.left + 12, row.top + 18, row.left + 30, row.top + 36);
                int ci = static_cast<int>(hits_.size());
                hits_.push_back({cb, HitKind::WslToggleCleanItem, static_cast<int>(i), -1});
                DrawCheckbox(cb, c.selected ? 2 : 0, false, hoveredHit_ == ci);
                DrawTextLine(c.category + L"  ·  " + c.pathOrTarget, D2D1::RectF(row.left + 42, row.top + 7, row.right - 110, row.top + 27), fmtMono_, palette_.textPrimary);
                DrawTextLine(c.detail, D2D1::RectF(row.left + 42, row.top + 28, row.right - 110, row.top + 46), fmtCaption_, palette_.textMuted);
                DrawTextLine(FormatBytes(c.sizeBytes), D2D1::RectF(row.right - 108, row.top, row.right - 14, row.bottom),
                             fmtRightBody_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_TRAILING);
            }
            y += 60.0f;
        }
        if (wslReport_.cleanItems.empty()) {
            DrawTextLine(L"WSL 内部非常干净，未发现旧 IDE 服务端或大额缓存", D2D1::RectF(view.left + 20, view.top + 120, view.right - 20, view.top + 160),
                         fmtTitle_, palette_.safe, DWRITE_TEXT_ALIGNMENT_CENTER);
        }
    }

    wslContentH_ = (y + wslScroll_) - startY;
    rt_->PopAxisAlignedClip();
}

} // namespace sysclean::ui
