#include "ui/i18n.hpp"
#include "ui/main_window.hpp"
#include "engine/win_utils.hpp"

#include <algorithm>
#include <cstdio>

namespace sysclean::ui {

using namespace util;

namespace {
constexpr UINT WM_APP_WSL_DONE = WM_APP + 107;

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
}

void MainWindow::EnsureWslInitialized() {
    if (wslInitialized_) return;
    wslInitialized_ = true;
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
        case HitKind::WslSelectDistro: {
            std::vector<std::wstring> labels;
            labels.reserve(wslReport_.distros.size());
            for (const auto& d : wslReport_.distros) {
                labels.push_back(d.name + L" · " + (d.isRunning ? sysclean::i18n::Text(L"运行中") : sysclean::i18n::Text(L"已休眠")));
            }
            POINT pt{};
            if (hit.rect.right > hit.rect.left && hit.rect.bottom > hit.rect.top) {
                pt.x = MulDiv(static_cast<int>(hit.rect.left + 0.5f), dpi_, 96);
                pt.y = MulDiv(static_cast<int>(hit.rect.bottom + 2.5f), dpi_, 96);
                ClientToScreen(hwnd_, &pt);
            } else {
                GetCursorPos(&pt);
            }
            int chosen = Popup(labels, selectedWslDistroIdx_, pt);
            if (chosen > 0 && chosen <= static_cast<int>(wslReport_.distros.size()) && chosen - 1 != selectedWslDistroIdx_) {
                selectedWslDistroIdx_ = chosen - 1;
                StartWslRefresh();
            }
            return true;
        }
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
    (void)centerRight;
    float pad = DipWidth() < 1000.0f ? 16.0f : 24.0f;
    bool busy = wslBusy_;
    const wchar_t* ctaLabel = busy ? sysclean::i18n::Text(L"正在处理...") : sysclean::i18n::Text(L"刷新 WSL 状态");
    float ctaW = std::clamp(MeasureTextWidth(dwriteFactory_, fmtCenterBtn_, ctaLabel) + 32.0f, 148.0f, 240.0f);
    D2D1_RECT_F cta = D2D1::RectF(w - pad - ctaW, 20.0f, w - pad, 56.0f);
    DrawTextLine(sysclean::i18n::Text(L"WSL 管家"), D2D1::RectF(centerLeft, 20.0f, cta.left - 16.0f, 56.0f), fmtPage_, palette_.textPrimary);
    int idx = static_cast<int>(hits_.size());
    if (!busy) hits_.push_back({cta, HitKind::WslRefresh, -1, -1});
    DrawButton(cta, ctaLabel, true, false, !busy && hoveredHit_ == idx, fmtCenterBtn_, busy);
}

void MainWindow::DrawWslSidebar(float h) { (void)h; }

void MainWindow::DrawWslInspector(float w, float h) {
    using sysclean::i18n::Text;
    float left = 0.0f;
    float padX = DipWidth() < 1000.0f ? 16.0f : 24.0f;
    float top = kHeaderHeight + 1.0f;
    float bottom = h - kStatusBarHeight;
    const bool bound = selectedWslDistroIdx_ >= 0 && selectedWslDistroIdx_ < static_cast<int>(wslReport_.distros.size()) &&
                       !wslReport_.scannedDistro.empty() &&
                       EqualsI(wslReport_.distros[selectedWslDistroIdx_].name, wslReport_.scannedDistro);

    const struct { WslSubMode value; const wchar_t* label; } tabs[] = {
        {WslSubMode::Params, L"启动参数可视化调优"},
        {WslSubMode::Services, L"内部启动项与服务"},
        {WslSubMode::CleanupCompact, L"内部清理与虚拟盘压缩"}};
    std::vector<const wchar_t*> tabLabels;
    for (const auto& t : tabs) tabLabels.push_back(Text(t.label));
    std::vector<float> tabWidths = AllocateTabWidths(dwriteFactory_, fmtBadge_, tabLabels, std::max(240.0f, w - padX * 2.0f));
    float tabX = padX;
    for (size_t ti = 0; ti < 3; ++ti) {
        D2D1_RECT_F rect = D2D1::RectF(tabX, top, tabX + tabWidths[ti], top + 40.0f);
        int idx = static_cast<int>(hits_.size());
        hits_.push_back({rect, HitKind::WslSubTab, static_cast<int>(tabs[ti].value), -1});
        DrawTab(rect, tabLabels[ti], wslSub_ == tabs[ti].value, hoveredHit_ == idx);
        tabX += tabWidths[ti];
    }
    top += 40.0f;

    bool hasDistros = !wslReport_.distros.empty();
    std::wstring distroLabel = Text(L"选择发行版");
    if (selectedWslDistroIdx_ >= 0 && selectedWslDistroIdx_ < static_cast<int>(wslReport_.distros.size())) {
        const auto& d = wslReport_.distros[selectedWslDistroIdx_];
        distroLabel = d.name + L" · " + (d.isRunning ? Text(L"运行中") : Text(L"已休眠")) + L" ▾";
    }
    float distroW = std::clamp(MeasureTextWidth(dwriteFactory_, fmtBadge_, distroLabel.c_str()) + 28.0f, 160.0f, std::min(320.0f, w - padX * 2.0f));
    D2D1_RECT_F distro = D2D1::RectF(padX, top + 6.0f, padX + distroW, top + 38.0f);
    int distroHit = static_cast<int>(hits_.size());
    if (hasDistros && !wslBusy_) hits_.push_back({distro, HitKind::WslSelectDistro, -1, -1});
    DrawButton(distro, distroLabel.c_str(), false, false, hasDistros && !wslBusy_ && hoveredHit_ == distroHit, fmtBadge_, !hasDistros || wslBusy_);

    if (!hasDistros && !wslBusy_) {
        DrawTextLine(Text(L"点击刷新读取发行版；读取可能启动发行版"),
                     D2D1::RectF(distro.right + 12.0f, top + 5.0f, w - padX, top + 39.0f), fmtCaption_, palette_.textSecondary);
    } else if (hasDistros && selectedWslDistroIdx_ >= 0 && selectedWslDistroIdx_ < static_cast<int>(wslReport_.distros.size())) {
        const auto& d = wslReport_.distros[selectedWslDistroIdx_];
        std::wstring metrics = L"WSL" + std::to_wstring(d.version);
        if (d.vhdxBytes > 0) metrics += std::wstring(L"  ·  ") + Text(L"虚拟盘: ") + FormatBytes(d.vhdxBytes);
        if (d.linuxUsedBytes > 0) metrics += std::wstring(L"  ·  ") + Text(L"Linux 已用: ") + FormatBytes(d.linuxUsedBytes);
        if (d.reclaimableVhdxBytes > 0) metrics += std::wstring(L"  ·  ") + Text(L"可回收: ") + FormatBytes(d.reclaimableVhdxBytes);
        DrawTextLine(metrics, D2D1::RectF(distro.right + 14.0f, top + 5.0f, w - padX, top + 39.0f),
                     fmtCaption_, d.reclaimableVhdxBytes > 0 ? palette_.moderate : palette_.textSecondary);
    }
    top += 44.0f;

    D2D1_RECT_F tb = D2D1::RectF(left, top, w, top + kToolbarHeight);
    brush_->SetColor(palette_.windowBg.ToD2D());
    rt_->FillRectangle(tb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(left, tb.bottom), D2D1::Point2F(w, tb.bottom), brush_, 1.0f);

    float titleRight = w - padX;
    if (wslSub_ == WslSubMode::Params && selectedWslDistroIdx_ >= 0 && selectedWslDistroIdx_ < static_cast<int>(wslReport_.distros.size())) {
        const wchar_t* compactLbl = Text(L"压缩回收 .vhdx 虚胖空间");
        float cw = std::clamp(MeasureTextWidth(dwriteFactory_, fmtBadge_, compactLbl) + 28.0f, 136.0f, 240.0f);
        D2D1_RECT_F compact = D2D1::RectF(w - padX - cw, tb.top + 10.0f, w - padX, tb.bottom - 10.0f);
        int idx = static_cast<int>(hits_.size());
        if (!wslBusy_ && bound) hits_.push_back({compact, HitKind::WslCompactVhdx, -1, -1});
        DrawButton(compact, compactLbl, false, false, !wslBusy_ && bound && hoveredHit_ == idx, fmtBadge_, wslBusy_ || !bound);
        titleRight = compact.left - 12.0f;
    } else if (wslSub_ == WslSubMode::CleanupCompact) {
        uint64_t selBytes = 0;
        for (const auto& c : wslReport_.cleanItems) if (c.selected) selBytes += c.sizeBytes;
        std::wstring cbLbl = std::wstring(Text(L"清理选中 (")) + FormatBytes(selBytes) + L")";
        float cbW = std::clamp(MeasureTextWidth(dwriteFactory_, fmtBadge_, cbLbl.c_str()) + 28.0f, 140.0f, 240.0f);
        D2D1_RECT_F cb = D2D1::RectF(w - padX - cbW, tb.top + 10.0f, w - padX, tb.bottom - 10.0f);
        int ci = static_cast<int>(hits_.size());
        bool canClean = !wslBusy_ && bound && selBytes > 0;
        if (canClean) hits_.push_back({cb, HitKind::WslRunClean, -1, -1});
        DrawButton(cb, cbLbl.c_str(), true, false, canClean && hoveredHit_ == ci, fmtBadge_, !canClean);
        titleRight = cb.left - 12.0f;
    }

    const wchar_t* title = (wslSub_ == WslSubMode::Params) ? Text(L".wslconfig 与 /etc/wsl.conf") :
                           (wslSub_ == WslSubMode::Services) ? Text(L"systemd 启动项与服务") :
                           Text(L"Linux 内部空间清理");
    DrawTextLine(title, D2D1::RectF(left + padX, tb.top, std::max(left + padX + 80.0f, titleRight), tb.bottom), fmtTitle_, palette_.textPrimary);

    D2D1_RECT_F view = D2D1::RectF(left, tb.bottom, w, bottom);
    rt_->PushAxisAlignedClip(view, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    float cardW = (w - left) - padX * 2.0f - 10.0f;
    float startY = view.top + 14.0f;
    float y = startY - wslScroll_;

    if (wslSub_ == WslSubMode::Params) {
        const wchar_t* onLbl = Text(L"已开启");
        const wchar_t* offLbl = Text(L"已关闭");
        float tgW = std::clamp(std::max(MeasureTextWidth(dwriteFactory_, fmtBadge_, onLbl),
                                        MeasureTextWidth(dwriteFactory_, fmtBadge_, offLbl)) + 26.0f, 82.0f, 128.0f);
        const wchar_t* defCycleLbl = Text(L"默认 (点击切换)");

        auto drawToggleRow = [&](const wchar_t* label, const wchar_t* desc, bool val, HitKind kind, int idx, bool disabled) {
            D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 52.0f);
            if (row.bottom >= view.top - 16.0f && row.top <= view.bottom + 16.0f) {
                FillRounded(row, 8.0f, palette_.cardBg);
                StrokeRounded(row, 8.0f, palette_.border, 1.0f);
                D2D1_RECT_F btn = D2D1::RectF(row.right - 14.0f - tgW, row.top + 12.0f, row.right - 14.0f, row.bottom - 12.0f);
                int bi = -1;
                if (!disabled) bi = PushClippedHit(btn, view, kind, idx, -1);
                DrawButton(btn, val ? onLbl : offLbl, val, false, bi >= 0 && hoveredHit_ == bi, fmtBadge_, disabled);
                DrawTextLine(label, D2D1::RectF(row.left + 14.0f, row.top + 6.0f, btn.left - 12.0f, row.top + 26.0f), fmtBodyBold_, palette_.textPrimary);
                DrawTextLine(desc, D2D1::RectF(row.left + 14.0f, row.top + 27.0f, btn.left - 12.0f, row.top + 46.0f), fmtCaption_, palette_.textMuted);
            }
            y += 58.0f;
        };
        auto drawCycleRow = [&](const wchar_t* label, const wchar_t* desc, const std::wstring& val, HitKind kind) {
            const wchar_t* btnLbl = val.empty() ? defCycleLbl : val.c_str();
            float cw = std::clamp(MeasureTextWidth(dwriteFactory_, fmtBadge_, btnLbl) + 26.0f, 108.0f, 220.0f);
            D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 52.0f);
            if (row.bottom >= view.top - 16.0f && row.top <= view.bottom + 16.0f) {
                FillRounded(row, 8.0f, palette_.cardBg);
                StrokeRounded(row, 8.0f, palette_.border, 1.0f);
                D2D1_RECT_F btn = D2D1::RectF(row.right - 14.0f - cw, row.top + 12.0f, row.right - 14.0f, row.bottom - 12.0f);
                int bi = -1;
                if (!wslBusy_) bi = PushClippedHit(btn, view, kind, 0, -1);
                DrawButton(btn, btnLbl, false, false, bi >= 0 && hoveredHit_ == bi, fmtBadge_, wslBusy_);
                DrawTextLine(label, D2D1::RectF(row.left + 14.0f, row.top + 6.0f, btn.left - 12.0f, row.top + 26.0f), fmtBodyBold_, palette_.textPrimary);
                DrawTextLine(desc, D2D1::RectF(row.left + 14.0f, row.top + 27.0f, btn.left - 12.0f, row.top + 46.0f), fmtCaption_, palette_.textMuted);
            }
            y += 58.0f;
        };

        const wchar_t* saveGLbl = Text(L"保存 .wslconfig");
        float saveGW = std::clamp(MeasureTextWidth(dwriteFactory_, fmtBadge_, saveGLbl) + 26.0f, 128.0f, 200.0f);
        D2D1_RECT_F saveG = D2D1::RectF(left + padX + cardW - saveGW, y, left + padX + cardW, y + 28.0f);
        int sgIdx = -1;
        if (!wslBusy_) sgIdx = PushClippedHit(saveG, view, HitKind::WslSaveGlobal, -1, -1);
        DrawButton(saveG, saveGLbl, true, false, sgIdx >= 0 && hoveredHit_ == sgIdx, fmtBadge_, wslBusy_);
        DrawTextLine(Text(L"Windows 全局虚拟机配置 (%USERPROFILE%\\.wslconfig)"),
                     D2D1::RectF(left + padX, y, saveG.left - 12.0f, y + 28.0f), fmtBodyBold_, palette_.accent);
        y += 36.0f;

        drawCycleRow(Text(L"memory (最大内存上限)"), Text(L"限制 vmmemWSL 占用宿主机内存总量"), wslReport_.globalConfig.memory, HitKind::WslCycleMemory);
        drawCycleRow(Text(L"autoMemoryReclaim (自动内存回收)"), Text(L"gradual/dropCache 自动将闲置页缓存归还 Windows"), wslReport_.globalConfig.autoMemoryReclaim, HitKind::WslCycleAutoReclaim);
        drawCycleRow(Text(L"networkingMode (网络模式)"), Text(L"mirrored 可彻底改善代理/VPN/局域网连通性"), wslReport_.globalConfig.networkingMode, HitKind::WslCycleNetMode);
        drawToggleRow(Text(L"sparseVhd (稀疏虚拟盘)"), Text(L"实验特性：允许 ext4.vhdx 随删除自动向宿主机释放空间"), wslReport_.globalConfig.sparseVhd, HitKind::WslToggleGlobalBool, 0, wslBusy_);
        drawToggleRow(Text(L"dnsTunneling (DNS 隧道)"), Text(L"改善代理与公司 VPN 下 WSL 域名解析失败"), wslReport_.globalConfig.dnsTunneling, HitKind::WslToggleGlobalBool, 1, wslBusy_);
        drawToggleRow(Text(L"autoProxy (自动继承 Windows 代理)"), Text(L"同步宿主机系统代理设置到 Linux 环境"), wslReport_.globalConfig.autoProxy, HitKind::WslToggleGlobalBool, 2, wslBusy_);
        y += 12.0f;

        const wchar_t* saveCLbl = Text(L"保存 wsl.conf");
        float saveCW = std::clamp(MeasureTextWidth(dwriteFactory_, fmtBadge_, saveCLbl) + 26.0f, 128.0f, 200.0f);
        D2D1_RECT_F saveC = D2D1::RectF(left + padX + cardW - saveCW, y, left + padX + cardW, y + 28.0f);
        int scIdx = -1;
        if (!wslBusy_ && bound) scIdx = PushClippedHit(saveC, view, HitKind::WslSaveConf, -1, -1);
        DrawButton(saveC, saveCLbl, true, false, scIdx >= 0 && hoveredHit_ == scIdx, fmtBadge_, wslBusy_ || !bound);
        DrawTextLine(Text(L"发行版内部配置 (/etc/wsl.conf)"),
                     D2D1::RectF(left + padX, y, saveC.left - 12.0f, y + 28.0f), fmtBodyBold_, palette_.accent);
        y += 36.0f;

        drawToggleRow(Text(L"boot.systemd (启用 systemd)"), Text(L"允许管理服务单元（Docker/SSH 等）"), wslReport_.distroConf.bootSystemd, HitKind::WslToggleConfBool, 0, wslBusy_ || !bound);
        drawToggleRow(Text(L"interop.appendWindowsPath (混入 Win PATH)"), Text(L"关闭可大幅加快 Bash/Zsh 命令与 Tab 补全响应速度"), wslReport_.distroConf.appendWindowsPath, HitKind::WslToggleConfBool, 1, wslBusy_ || !bound);
        drawToggleRow(Text(L"interop.enabled (Windows 互操作)"), Text(L"允许在 Linux 中直接运行 .exe 程序"), wslReport_.distroConf.interopEnabled, HitKind::WslToggleConfBool, 2, wslBusy_ || !bound);
        drawToggleRow(Text(L"automount.enabled (自动挂载盘符)"), Text(L"自动挂载 /mnt/c, /mnt/d 等本地磁盘"), wslReport_.distroConf.automountEnabled, HitKind::WslToggleConfBool, 3, wslBusy_ || !bound);
    } else if (wslSub_ == WslSubMode::Services) {
        if (!bound && !wslBusy_) {
            DrawTextLine(Text(L"尚未读取发行版，请先点击右上角“刷新 WSL 状态”。"),
                         D2D1::RectF(view.left + padX, view.top + 100.0f, view.right - padX, view.top + 136.0f),
                         fmtTitle_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
            y += 150.0f;
        } else if (wslBusy_ && wslReport_.services.empty()) {
            DrawTextLine(Text(L"正在扫描..."),
                         D2D1::RectF(view.left + padX, view.top + 100.0f, view.right - padX, view.top + 136.0f),
                         fmtTitle_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_CENTER);
            y += 150.0f;
        } else if (wslReport_.services.empty()) {
            DrawTextLine(Text(L"未检测到该发行版的 systemd 服务"),
                         D2D1::RectF(view.left + padX, view.top + 100.0f, view.right - padX, view.top + 136.0f),
                         fmtTitle_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
            y += 150.0f;
        } else {
            std::vector<size_t> customIdxs;
            std::vector<size_t> defaultIdxs;
            for (size_t i = 0; i < wslReport_.services.size(); ++i) {
                if (wslReport_.services[i].isUserCustom) customIdxs.push_back(i);
                else defaultIdxs.push_back(i);
            }

            const wchar_t* staticLbl = Text(L"静态触发");
            const wchar_t* enLbl = Text(L"已启用");
            const wchar_t* disLbl = Text(L"已禁用");
            float svcBtnW = std::clamp(std::max({MeasureTextWidth(dwriteFactory_, fmtBadge_, staticLbl),
                                                 MeasureTextWidth(dwriteFactory_, fmtBadge_, enLbl),
                                                 MeasureTextWidth(dwriteFactory_, fmtBadge_, disLbl)}) + 26.0f, 84.0f, 148.0f);

            auto drawSectionHeader = [&](int secIdx, const std::wstring& label, const std::wstring& rightMeta, const Color& accentCol) {
                D2D1_RECT_F sec = D2D1::RectF(left + padX, y, left + padX + cardW, y + kCategorySectionHeight);
                if (sec.bottom >= view.top - 16.0f && sec.top <= view.bottom + 16.0f) {
                    FillRounded(sec, 8.0f, palette_.sidebarBg);
                    StrokeRounded(sec, 8.0f, palette_.divider, 1.0f);
                    FillRounded(D2D1::RectF(sec.left + 1.0f, sec.top + 9.0f, sec.left + 4.5f, sec.bottom - 9.0f), 2.0f, accentCol);
                    int shIdx = PushClippedHit(sec, view, HitKind::WslToggleServiceSection, secIdx, -1);
                    if (shIdx >= 0 && hoveredHit_ == shIdx) FillRounded(sec, 8.0f, palette_.cardHoverBg);
                    float metaW = std::min(cardW * 0.45f, MeasureTextWidth(dwriteFactory_, fmtCaption_, rightMeta.c_str()) + 12.0f);
                    DrawTextLine(wslSectionCollapsed_[secIdx] ? L"▸" : L"▾",
                                 D2D1::RectF(sec.left + 12.0f, sec.top, sec.left + 30.0f, sec.bottom),
                                 fmtCenterBtn_, accentCol, DWRITE_TEXT_ALIGNMENT_CENTER);
                    DrawTextLine(rightMeta, D2D1::RectF(sec.right - 14.0f - metaW, sec.top, sec.right - 14.0f, sec.bottom),
                                 fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                    DrawTextLine(label, D2D1::RectF(sec.left + 32.0f, sec.top, sec.right - 24.0f - metaW, sec.bottom),
                                 fmtTitle_, palette_.textPrimary);
                }
                y += kCategorySectionHeight + 8.0f;
            };

            auto drawServiceCard = [&](size_t i) {
                const auto& s = wslReport_.services[i];
                float hdrH = 54.0f;
                float drawerH = s.expanded ? 74.0f : 0.0f;
                float totalH = hdrH + drawerH;
                D2D1_RECT_F card = D2D1::RectF(left + padX + 18.0f, y, left + padX + cardW, y + totalH);
                if (card.bottom >= view.top - 16.0f && card.top <= view.bottom + 16.0f) {
                    FillRounded(card, 8.0f, palette_.cardBg);
                    Color borderCol = s.isUserCustom ? palette_.accent
                                                     : (s.recommendedDisable && s.isEnabled ? palette_.moderate : palette_.border);
                    StrokeRounded(card, 8.0f, borderCol, s.isUserCustom ? 1.15f : 1.0f);

                    D2D1_RECT_F hdr = D2D1::RectF(card.left, card.top, card.right, card.top + hdrH);
                    int exIdx = PushClippedHit(hdr, view, HitKind::WslExpandService, static_cast<int>(i), -1);
                    if (exIdx >= 0 && hoveredHit_ == exIdx) FillRounded(hdr, 8.0f, palette_.cardHoverBg);

                    bool isStatic = (s.enableState == L"static");
                    D2D1_RECT_F tg = D2D1::RectF(hdr.right - 14.0f - svcBtnW, hdr.top + 12.0f, hdr.right - 14.0f, hdr.bottom - 12.0f);
                    int ti = -1;
                    if (!isStatic && !wslBusy_) ti = PushClippedHit(tg, view, HitKind::WslToggleService, static_cast<int>(i), -1);
                    DrawButton(tg, isStatic ? staticLbl : (s.isEnabled ? enLbl : disLbl),
                               !isStatic && s.isEnabled, false, ti >= 0 && hoveredHit_ == ti, fmtBadge_, isStatic || wslBusy_);

                    float px = tg.left - 10.0f;
                    if (s.isRunning) DrawPillBadge(px, hdr.top + 17.0f, Text(L"运行中"), palette_.safe, palette_.safeSoft, false);
                    if (s.isUserCustom) {
                        if (s.scope == WslUnitScope::User) {
                            std::wstring ulbl = s.linuxUser.empty() ? std::wstring(Text(L"用户级")) : (std::wstring(Text(L"用户级 (")) + s.linuxUser + L")");
                            DrawPillBadge(px, hdr.top + 17.0f, ulbl.c_str(), palette_.safe, palette_.safeSoft, false);
                        } else {
                            DrawPillBadge(px, hdr.top + 17.0f, Text(L"系统级"), palette_.moderate, palette_.moderateSoft, false);
                        }
                        DrawPillBadge(px, hdr.top + 17.0f, Text(L"用户手动"), palette_.accent, palette_.accentSoft, false);
                    } else {
                        if (s.recommendedDisable) DrawPillBadge(px, hdr.top + 17.0f, Text(L"建议禁用"), palette_.moderate, palette_.moderateSoft, false);
                        if (s.bootMillis >= 100.0) {
                            wchar_t tb2[32] = {};
                            swprintf(tb2, 32, L"%.1fs", s.bootMillis / 1000.0);
                            DrawPillBadge(px, hdr.top + 17.0f, tb2, palette_.textSecondary, palette_.lockedSoft, false);
                        }
                        DrawPillBadge(px, hdr.top + 17.0f, Text(L"系统默认"), palette_.textSecondary, palette_.lockedSoft, false);
                    }

                    DrawTextLine(s.expanded ? L"▾" : L"▸",
                                 D2D1::RectF(hdr.left + 10.0f, hdr.top, hdr.left + 26.0f, hdr.bottom),
                                 fmtCenterBtn_, s.isUserCustom ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);

                    float unitRight = std::max(hdr.left + 90.0f, px - 6.0f);
                    DrawTextLine(s.unitName, D2D1::RectF(hdr.left + 30.0f, hdr.top + 7.0f, unitRight, hdr.top + 28.0f),
                                 fmtBodyBold_, palette_.textPrimary);
                    std::wstring descLine = s.description.empty() ? s.unitFilePath : s.description;
                    DrawTextLine(descLine, D2D1::RectF(hdr.left + 30.0f, hdr.top + 29.0f, tg.left - 12.0f, hdr.top + 48.0f),
                                 fmtCaption_, palette_.textMuted);

                    if (s.expanded) {
                        brush_->SetColor(palette_.divider.ToD2D());
                        rt_->DrawLine(D2D1::Point2F(card.left + 12.0f, hdr.bottom), D2D1::Point2F(card.right - 12.0f, hdr.bottom), brush_, 1.0f);
                        D2D1_RECT_F drw = D2D1::RectF(card.left + 30.0f, hdr.bottom + 6.0f, card.right - 12.0f, card.bottom - 6.0f);
                        FillRounded(drw, 6.0f, palette_.itemRowBg);
                        brush_->SetColor(palette_.accent.ToD2D());
                        rt_->DrawLine(D2D1::Point2F(card.left + 21.0f, drw.top + 4.0f),
                                      D2D1::Point2F(card.left + 21.0f, drw.bottom - 4.0f), brush_, 2.5f);
                        std::wstring fpLine = std::wstring(Text(L"单元文件: ")) + (s.unitFilePath.empty() ? std::wstring(Text(L"(未提供)")) : s.unitFilePath);
                        std::wstring stText = s.activeSubState.empty() ? (s.isRunning ? L"active (running)" : L"inactive") : s.activeSubState;
                        std::wstring scopeText = (s.scope == WslUnitScope::User)
                                                     ? (L"systemd --user (" + (s.linuxUser.empty() ? L"user" : s.linuxUser) + L")")
                                                     : L"systemd (system)";
                        std::wstring metaLine = std::wstring(Text(L"状态: ")) + stText + Text(L"  ·  自启策略: ") + s.enableState + Text(L"  ·  作用域: ") + scopeText;
                        if (s.bootMillis >= 10.0) {
                            wchar_t bt[32] = {};
                            swprintf(bt, 32, Text(L"  ·  启动耗时: %.2fs"), s.bootMillis / 1000.0);
                            metaLine += bt;
                        }
                        std::wstring exLine = std::wstring(Text(L"启动命令: ")) + (s.execStart.empty() ? std::wstring(Text(L"(timer 或无 ExecStart)")) : s.execStart);
                        DrawTextLine(fpLine, D2D1::RectF(drw.left + 12.0f, drw.top + 4.0f, drw.right - 10.0f, drw.top + 22.0f), fmtMono_, palette_.textPrimary);
                        DrawTextLine(metaLine, D2D1::RectF(drw.left + 12.0f, drw.top + 23.0f, drw.right - 10.0f, drw.top + 40.0f), fmtCaption_, palette_.textSecondary);
                        DrawTextLine(exLine, D2D1::RectF(drw.left + 12.0f, drw.top + 41.0f, drw.right - 10.0f, drw.top + 59.0f), fmtMono_, palette_.textMuted);
                    }
                }
                y += totalH + 6.0f;
            };

            size_t customRunning = 0;
            for (size_t i : customIdxs) if (wslReport_.services[i].isRunning) ++customRunning;
            std::wstring customMeta = std::wstring(Text(L"共 ")) + std::to_wstring(customIdxs.size()) + Text(L" 项 · ") +
                                      std::to_wstring(customRunning) + Text(L" 运行中");
            drawSectionHeader(0, Text(L"用户手动添加的 systemd 启动项"), customMeta, palette_.accent);
            if (!wslSectionCollapsed_[0]) {
                const float gTop = y - 8.0f;
                if (customIdxs.empty()) {
                    DrawTextLine(Text(L"未检测到用户手动添加的 systemd 单元（/etc/systemd/system 或 ~/.config/systemd/user）"),
                                 D2D1::RectF(left + padX + 18.0f, y, left + padX + cardW - 12.0f, y + 26.0f), fmtCaption_, palette_.textMuted);
                    y += 32.0f;
                } else {
                    for (size_t i : customIdxs) drawServiceCard(i);
                }
                const float gBot = y - 6.0f;
                if (gBot > gTop) {
                    brush_->SetColor(palette_.divider.ToD2D());
                    rt_->DrawLine(D2D1::Point2F(left + padX + 8.0f, gTop),
                                  D2D1::Point2F(left + padX + 8.0f, gBot), brush_, 1.5f);
                }
                y += 8.0f;
            }

            size_t recDisable = 0;
            for (size_t i : defaultIdxs) if (wslReport_.services[i].recommendedDisable) ++recDisable;
            std::wstring defMeta = std::wstring(Text(L"共 ")) + std::to_wstring(defaultIdxs.size()) + Text(L" 项 · ") +
                                   std::to_wstring(recDisable) + Text(L" 项可精简");
            drawSectionHeader(1, Text(L"系统默认 systemd 服务"), defMeta, palette_.textSecondary);
            if (!wslSectionCollapsed_[1]) {
                const float gTop = y - 8.0f;
                for (size_t i : defaultIdxs) drawServiceCard(i);
                const float gBot = y - 6.0f;
                if (gBot > gTop) {
                    brush_->SetColor(palette_.divider.ToD2D());
                    rt_->DrawLine(D2D1::Point2F(left + padX + 8.0f, gTop),
                                  D2D1::Point2F(left + padX + 8.0f, gBot), brush_, 1.5f);
                }
                y += 8.0f;
            }

            if (!wslReport_.extraBootEntries.empty()) {
                std::wstring bootMeta = std::wstring(Text(L"共 ")) + std::to_wstring(wslReport_.extraBootEntries.size()) + Text(L" 项");
                drawSectionHeader(2, Text(L"计划任务与启动脚本 (cron / rc.local)"), bootMeta, palette_.moderate);
                if (!wslSectionCollapsed_[2]) {
                    const float gTop = y - 8.0f;
                    for (const auto& entry : wslReport_.extraBootEntries) {
                        D2D1_RECT_F row = D2D1::RectF(left + padX + 18.0f, y, left + padX + cardW, y + 34.0f);
                        if (row.bottom >= view.top - 16.0f && row.top <= view.bottom + 16.0f) {
                            FillRounded(row, 6.0f, palette_.cardBg);
                            StrokeRounded(row, 6.0f, palette_.border, 1.0f);
                            DrawTextLine(entry, D2D1::RectF(row.left + 12.0f, row.top, row.right - 12.0f, row.bottom), fmtMono_, palette_.textPrimary);
                        }
                        y += 40.0f;
                    }
                    const float gBot = y - 6.0f;
                    if (gBot > gTop) {
                        brush_->SetColor(palette_.divider.ToD2D());
                        rt_->DrawLine(D2D1::Point2F(left + padX + 8.0f, gTop),
                                      D2D1::Point2F(left + padX + 8.0f, gBot), brush_, 1.5f);
                    }
                }
            }
        }
    } else {
        if (!bound && !wslBusy_) {
            DrawTextLine(Text(L"尚未读取发行版，请先点击右上角“刷新 WSL 状态”。"),
                         D2D1::RectF(view.left + padX, view.top + 110.0f, view.right - padX, view.top + 146.0f),
                         fmtTitle_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
            y += 160.0f;
        } else if (wslBusy_ && wslReport_.cleanItems.empty()) {
            DrawTextLine(Text(L"正在扫描..."),
                         D2D1::RectF(view.left + padX, view.top + 110.0f, view.right - padX, view.top + 146.0f),
                         fmtTitle_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_CENTER);
            y += 160.0f;
        } else {
            for (size_t i = 0; i < wslReport_.cleanItems.size(); ++i) {
                const auto& c = wslReport_.cleanItems[i];
                D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 56.0f);
                if (row.bottom >= view.top - 16.0f && row.top <= view.bottom + 16.0f) {
                    FillRounded(row, 8.0f, palette_.cardBg);
                    StrokeRounded(row, 8.0f, palette_.border, 1.0f);
                    D2D1_RECT_F cbHit = D2D1::RectF(row.left + 4.0f, row.top + 10.0f, row.left + 40.0f, row.top + 46.0f);
                    int ci = PushClippedHit(cbHit, view, HitKind::WslToggleCleanItem, static_cast<int>(i), -1);
                    D2D1_RECT_F cb = D2D1::RectF(row.left + 13.0f, row.top + 19.0f, row.left + 31.0f, row.top + 37.0f);
                    DrawCheckbox(cb, c.selected ? 2 : 0, false, ci >= 0 && hoveredHit_ == ci);
                    std::wstring szText = FormatBytes(c.sizeBytes);
                    float szW = std::max(88.0f, MeasureTextWidth(dwriteFactory_, fmtRightBody_, szText.c_str()) + 12.0f);
                    float textRight = row.right - 14.0f - szW - 12.0f;
                    DrawTextLine(szText, D2D1::RectF(row.right - 14.0f - szW, row.top, row.right - 14.0f, row.bottom),
                                 fmtRightBody_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                    DrawTextLine(c.category + L"  ·  " + c.pathOrTarget, D2D1::RectF(row.left + 44.0f, row.top + 8.0f, textRight, row.top + 28.0f), fmtMono_, palette_.textPrimary);
                    DrawTextLine(c.detail, D2D1::RectF(row.left + 44.0f, row.top + 30.0f, textRight, row.top + 48.0f), fmtCaption_, palette_.textMuted);
                }
                y += 62.0f;
            }
            if (wslReport_.cleanItems.empty()) {
                DrawTextLine(Text(L"WSL 内部非常干净，未发现旧 IDE 服务端或大额缓存"),
                             D2D1::RectF(view.left + padX, view.top + 110.0f, view.right - padX, view.top + 146.0f),
                             fmtTitle_, palette_.safe, DWRITE_TEXT_ALIGNMENT_CENTER);
                y += 160.0f;
            }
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
