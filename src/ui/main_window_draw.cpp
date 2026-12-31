#include "ui/main_window_internal.hpp"
#include "engine/policy.hpp"

#include <algorithm>
#include <cmath>

namespace sysclean::ui {

using namespace util;

// ---------- Direct2D Painting Primitives ----------

void MainWindow::FillRounded(const D2D1_RECT_F& r, float radius, const Color& c) {
    brush_->SetColor(c.ToD2D());
    rt_->FillRoundedRectangle(D2D1::RoundedRect(r, radius, radius), brush_);
}

void MainWindow::StrokeRounded(const D2D1_RECT_F& r, float radius, const Color& c, float width) {
    brush_->SetColor(c.ToD2D());
    rt_->DrawRoundedRectangle(D2D1::RoundedRect(r, radius, radius), brush_, width);
}

void MainWindow::DrawTextLine(
    const std::wstring& text,
    const D2D1_RECT_F& r,
    IDWriteTextFormat* fmt,
    const Color& c,
    DWRITE_TEXT_ALIGNMENT hAlign) {
    if (!fmt || text.empty() || r.right<=r.left || r.bottom<=r.top) return;
    fmt->SetTextAlignment(hAlign);
    brush_->SetColor(c.ToD2D());
    if(fmt==fmtMono_ && text.size()>10 && text.find_first_of(L"\\/")!=std::wstring::npos) {
        size_t limit=static_cast<size_t>((r.right-r.left)/8.f);
        if(limit>=10 && text.size()>limit) {
            auto middle=text.substr(0,4)+L"…"+text.substr(text.size()-limit+5);
            rt_->DrawText(middle.c_str(),UINT32(middle.size()),fmt,r,brush_,D2D1_DRAW_TEXT_OPTIONS_CLIP);
            return;
        }
    }
    rt_->DrawText(text.c_str(), static_cast<UINT32>(text.size()), fmt, r, brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP);
}

void MainWindow::DrawCheckbox(const D2D1_RECT_F& box, int checkState, bool disabled, bool hovered) {
    if (disabled) {
        FillRounded(box, 4.5f, palette_.lockedSoft);
        StrokeRounded(box, 4.5f, palette_.border, 1.0f);
        return;
    }
    if (checkState == 2 || checkState == 1) {
        FillRounded(box, 4.5f, hovered ? palette_.accentHover : palette_.accent);
        brush_->SetColor(palette_.accentTextOn.ToD2D());
        if (checkState == 2) {
            float cx = box.left;
            float cy = box.top;
            float w = box.right - box.left;
            float h = box.bottom - box.top;
            rt_->DrawLine(D2D1::Point2F(cx + w * 0.24f, cy + h * 0.52f),
                          D2D1::Point2F(cx + w * 0.43f, cy + h * 0.72f), brush_, 2.0f);
            rt_->DrawLine(D2D1::Point2F(cx + w * 0.43f, cy + h * 0.72f),
                          D2D1::Point2F(cx + w * 0.77f, cy + h * 0.30f), brush_, 2.0f);
        } else {
            float my = (box.top + box.bottom) * 0.5f;
            rt_->DrawLine(D2D1::Point2F(box.left + 4.0f, my),
                          D2D1::Point2F(box.right - 4.0f, my), brush_, 2.0f);
        }
    } else {
        FillRounded(box, 4.5f, hovered ? palette_.cardHoverBg : palette_.windowBg);
        StrokeRounded(box, 4.5f, hovered ? palette_.accent : palette_.borderStrong, 1.4f);
    }
}

void MainWindow::DrawPillBadge(float& x, float cy, const wchar_t* text, const Color& fg, const Color& bg, bool fromLeft) {
    size_t len = wcslen(text);
    IDWriteTextLayout* layout = nullptr;
    float textW = static_cast<float>(len) * 11.0f;
    if (SUCCEEDED(dwriteFactory_->CreateTextLayout(text, static_cast<UINT32>(len), fmtBadge_, 260.0f, 20.0f, &layout)) && layout) {
        DWRITE_TEXT_METRICS m = {};
        if (SUCCEEDED(layout->GetMetrics(&m))) textW = m.widthIncludingTrailingWhitespace;
        layout->Release();
    }
    float pillW = textW + 14.0f;
    float pillH = 20.0f;
    D2D1_RECT_F r = fromLeft
                        ? D2D1::RectF(x, cy - pillH * 0.5f, x + pillW, cy + pillH * 0.5f)
                        : D2D1::RectF(x - pillW, cy - pillH * 0.5f, x, cy + pillH * 0.5f);
    FillRounded(r, 10.0f, bg);
    DrawTextLine(text, r, fmtBadge_, fg, DWRITE_TEXT_ALIGNMENT_CENTER);
    x = fromLeft ? (r.right + 8.0f) : (r.left - 8.0f);
}

void MainWindow::DrawButton(const D2D1_RECT_F& r, const wchar_t* label, bool primary, bool danger, bool hovered,
                            IDWriteTextFormat* fmt, bool disabled) {
    if (disabled) {
        FillRounded(r, 8.0f, palette_.lockedSoft);
        StrokeRounded(r, 8.0f, palette_.border, 1.0f);
        DrawTextLine(label, r, fmt, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
        return;
    }
    if (primary) {
        Color bg = danger ? (hovered ? palette_.dangerHover : palette_.danger)
                          : (hovered ? palette_.accentHover : palette_.accent);
        FillRounded(r, 6.0f, bg);
        DrawTextLine(label, r, fmt, palette_.accentTextOn, DWRITE_TEXT_ALIGNMENT_CENTER);
    } else {
        FillRounded(r, 6.0f, hovered ? palette_.cardHoverBg : palette_.cardBg);
        StrokeRounded(r, 6.0f, hovered ? palette_.accent : palette_.borderStrong, 1.0f);
        DrawTextLine(label, r, fmt, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_CENTER);
    }
}

void MainWindow::DrawCategoryIcon(CategoryId id, const D2D1_RECT_F& r, const Color& color) {
    float cx = (r.left + r.right) * 0.5f;
    float cy = (r.top + r.bottom) * 0.5f;
    float s = std::min(r.right - r.left, r.bottom - r.top) * 0.5f;
    brush_->SetColor(color.ToD2D());

    switch (id) {
        case CategoryId::SysTemp: {
            rt_->DrawLine(D2D1::Point2F(cx, cy - s * 0.72f), D2D1::Point2F(cx, cy + s * 0.72f), brush_, 1.8f);
            rt_->DrawLine(D2D1::Point2F(cx - s * 0.72f, cy), D2D1::Point2F(cx + s * 0.72f, cy), brush_, 1.8f);
            rt_->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(cx, cy), s * 0.34f, s * 0.34f), brush_, 1.6f);
            break;
        }
        case CategoryId::WinDeep: {
            float g = s * 0.14f;
            float b = s * 0.56f;
            rt_->FillRectangle(D2D1::RectF(cx - b, cy - b, cx - g, cy - g), brush_);
            rt_->FillRectangle(D2D1::RectF(cx + g, cy - b, cx + b, cy - g), brush_);
            rt_->FillRectangle(D2D1::RectF(cx - b, cy + g, cx - g, cy + b), brush_);
            rt_->FillRectangle(D2D1::RectF(cx + g, cy + g, cx + b, cy + b), brush_);
            break;
        }
        case CategoryId::InstallLeftovers: {
            D2D1_RECT_F box = D2D1::RectF(cx - s * 0.65f, cy - s * 0.55f, cx + s * 0.65f, cy + s * 0.65f);
            rt_->DrawRoundedRectangle(D2D1::RoundedRect(box, 2.5f, 2.5f), brush_, 1.6f);
            rt_->DrawLine(D2D1::Point2F(cx - s * 0.65f, cy - s * 0.12f), D2D1::Point2F(cx + s * 0.65f, cy - s * 0.12f), brush_, 1.5f);
            rt_->DrawLine(D2D1::Point2F(cx, cy - s * 0.12f), D2D1::Point2F(cx, cy + s * 0.65f), brush_, 1.4f);
            break;
        }
        case CategoryId::RegistryLeftovers: {
            float ys[3] = {cy - s * 0.45f, cy, cy + s * 0.45f};
            float ks[3] = {cx - s * 0.25f, cx + s * 0.25f, cx - s * 0.05f};
            for (int i = 0; i < 3; ++i) {
                rt_->DrawLine(D2D1::Point2F(cx - s * 0.7f, ys[i]), D2D1::Point2F(cx + s * 0.7f, ys[i]), brush_, 1.5f);
                rt_->FillEllipse(D2D1::Ellipse(D2D1::Point2F(ks[i], ys[i]), 2.8f, 2.8f), brush_);
            }
            break;
        }
        case CategoryId::BrokenShortcuts: {
            rt_->DrawRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(cx - s * 0.7f, cy - s * 0.2f, cx - s * 0.05f, cy + s * 0.35f), 3.0f, 3.0f), brush_, 1.6f);
            rt_->DrawRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(cx + s * 0.05f, cy - s * 0.35f, cx + s * 0.7f, cy + s * 0.2f), 3.0f, 3.0f), brush_, 1.6f);
            break;
        }
        case CategoryId::AppCaches: {
            rt_->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(cx, cy), s * 0.66f, s * 0.66f), brush_, 1.6f);
            rt_->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(cx, cy), s * 0.30f, s * 0.66f), brush_, 1.3f);
            rt_->DrawLine(D2D1::Point2F(cx - s * 0.65f, cy), D2D1::Point2F(cx + s * 0.65f, cy), brush_, 1.3f);
            break;
        }
        case CategoryId::DevCaches: {
            rt_->DrawLine(D2D1::Point2F(cx - s * 0.28f, cy - s * 0.48f), D2D1::Point2F(cx - s * 0.7f, cy), brush_, 1.7f);
            rt_->DrawLine(D2D1::Point2F(cx - s * 0.7f, cy), D2D1::Point2F(cx - s * 0.28f, cy + s * 0.48f), brush_, 1.7f);
            rt_->DrawLine(D2D1::Point2F(cx + s * 0.28f, cy - s * 0.48f), D2D1::Point2F(cx + s * 0.7f, cy), brush_, 1.7f);
            rt_->DrawLine(D2D1::Point2F(cx + s * 0.7f, cy), D2D1::Point2F(cx + s * 0.28f, cy + s * 0.48f), brush_, 1.7f);
            rt_->DrawLine(D2D1::Point2F(cx + s * 0.1f, cy - s * 0.56f), D2D1::Point2F(cx - s * 0.1f, cy + s * 0.56f), brush_, 1.5f);
            break;
        }
        case CategoryId::Count:
            break;
    }
}

void MainWindow::OnPaint() {
    if (!rt_ && !CreateD2DResources()) {
        smokeRenderOk_ = false;
        return;
    }

    hits_.clear();
    SyncNavButtons();
    float w = DipWidth();
    float h = DipHeight();

    rt_->BeginDraw();
    rt_->Clear(palette_.windowBg.ToD2D());

    DrawNavigation();
    size_t navCount=hits_.size();
    float offset=NavWidth();
    w-=offset;
    rt_->SetTransform(D2D1::Matrix3x2F::Translation(offset,0));
    rt_->PushAxisAlignedClip({0,0,w,h},D2D1_ANTIALIAS_MODE_ALIASED);
    if(toolIndex_>=0) {
        const wchar_t* titles[]={L"开发缓存",L"空间迁移",L"白名单与规则",L"历史与备份"};
        DrawTextLine(sysclean::i18n::Text(titles[toolIndex_]),{24,16,w-24,68},fmtPage_,palette_.textPrimary);
        brush_->SetColor(palette_.divider.ToD2D());
        rt_->DrawLine(D2D1::Point2F(0.f,kHeaderHeight-0.5f),D2D1::Point2F(w,kHeaderHeight-0.5f),brush_,1.f);
    } else {
    DrawHeader(w);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(0.f,kHeaderHeight-0.5f),D2D1::Point2F(w,kHeaderHeight-0.5f),brush_,1.f);
    if (activeTab_ == AppTab::SpaceDiff) {
        DrawSpaceSidebar(h);
        if (spaceSubMode_ == SpaceSubMode::DupHunter) DrawDupInspector(w, h);
        else DrawSpaceInspector(w, h);
    } else if (activeTab_ == AppTab::Uninstaller) {
        DrawUninstallerSidebar(h);
        DrawUninstallerInspector(w, h);
    } else if (activeTab_ == AppTab::StartupMgr) {
        DrawStartupSidebar(h);
        DrawStartupInspector(w, h);
    } else if (activeTab_ == AppTab::SecurityAudit) {
        DrawSecuritySidebar(h);
        DrawSecurityInspector(w, h);
    } else if (activeTab_ == AppTab::WslMgr) {
        DrawWslSidebar(h);
        DrawWslInspector(w, h);
    } else {
        DrawInspector(w, h);
    }
    DrawStatusBar(w, h);
    }
    if(keyboardHit_>=int(navCount) && keyboardHit_<int(hits_.size()) && GetFocus()==hwnd_)
        StrokeRounded(hits_[keyboardHit_].rect,6,palette_.accent,2);
    rt_->PopAxisAlignedClip();
    rt_->SetTransform(D2D1::Matrix3x2F::Identity());
    for(size_t i=navCount;i<hits_.size();++i){hits_[i].rect.left+=offset;hits_[i].rect.right+=offset;}

    HRESULT hr = rt_->EndDraw();
    if (hr == D2DERR_RECREATE_TARGET) {
        DiscardDeviceResources();
        InvalidateRect(hwnd_, nullptr, FALSE);
        smokeRenderOk_ = false;
    } else {
        smokeRenderOk_ = SUCCEEDED(hr);
    }
}

#include "ui/cleaner_shell.inc"

void MainWindow::DrawStatusBar(float w, float h) {
    D2D1_RECT_F sb = D2D1::RectF(0.0f, h - kStatusBarHeight, w, h);
    brush_->SetColor(palette_.statusBarBg.ToD2D());
    rt_->FillRectangle(sb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(0.0f, sb.top), D2D1::Point2F(w, sb.top), brush_, 1.0f);

    const std::wstring wslStatusCopy = (activeTab_ == AppTab::WslMgr) ? GetWslStatus() : std::wstring();
    const std::wstring& barText = (activeTab_ == AppTab::SpaceDiff) ? spaceStatusText_ :
                                  (activeTab_ == AppTab::Uninstaller) ? uninstStatus_ :
                                  (activeTab_ == AppTab::StartupMgr) ? startupStatus_ :
                                  (activeTab_ == AppTab::SecurityAudit) ? securityStatus_ :
                                  (activeTab_ == AppTab::WslMgr) ? wslStatusCopy : statusText_;
    const bool hasBackup=activeTab_==AppTab::Cleaner && !lastClean_.registryBackupFile.empty();
    DrawTextLine(barText,{18,sb.top,w-(hasBackup?338.f:18.f),sb.bottom},fmtCaption_,palette_.textSecondary);

    if (activeTab_ == AppTab::Cleaner && !lastClean_.registryBackupFile.empty()) {
        std::wstring bkp = sysclean::i18n::Text(L"注册表备份已保存 (点击打开)");
        D2D1_RECT_F linkRect = D2D1::RectF(w - 320.0f, sb.top, w - 18.0f, sb.bottom);
        int idx = static_cast<int>(hits_.size());
        hits_.push_back({linkRect, HitKind::StatusBackupLink, -1, -1});
        DrawTextLine(bkp, linkRect, fmtCaption_, hoveredHit_ == idx ? palette_.accentHover : palette_.accent, DWRITE_TEXT_ALIGNMENT_TRAILING);
    }
}

} // namespace sysclean::ui
