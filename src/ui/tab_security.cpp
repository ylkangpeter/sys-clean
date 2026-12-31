#include "ui/i18n.hpp"
#include "engine/history.hpp"
#include "engine/policy.hpp"
#include "ui/main_window.hpp"
#include "engine/win_utils.hpp"

#include <algorithm>
#include <cstdio>

namespace sysclean::ui {

using namespace util;

namespace {
constexpr UINT WM_APP_SECURITY_DONE = WM_APP + 106;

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
    if (text.empty() || maxW <= 20.0f) return minH;
    if (!factory || !fmt) return minH;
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

float MeasurePillWidth(IDWriteFactory* factory, IDWriteTextFormat* fmt, const wchar_t* text) {
    return MeasureTextWidth(factory, fmt, text) + 14.0f;
}

std::vector<float> AllocateTabWidths(IDWriteFactory* factory, IDWriteTextFormat* fmt,
                                     const std::vector<const wchar_t*>& labels, float totalW) {
    std::vector<float> ideal;
    ideal.reserve(labels.size());
    float sum = 0.0f;
    for (const wchar_t* s : labels) {
        float iw = std::max(88.0f, MeasureTextWidth(factory, fmt, s) + 28.0f);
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

void MainWindow::EnsureSecurityInitialized() {
    if (securityInitialized_) return;
    securityInitialized_ = true;
    StartSecurityAudit();
}

void MainWindow::StartSecurityAudit() {
    if (securityScanning_) return;
    if (securityWorker_.joinable()) securityWorker_.join();
    securityCancel_.store(false);
    securityScanning_ = true;
    securityDetail_=-1;
    securityStatus_ = sysclean::i18n::Text(L"正在执行系统限制、Hook DLL、浏览器组织策略、远控与 Root CA 审计...");
    InvalidateRect(hwnd_, nullptr, FALSE);

    securityWorker_ = std::thread([this]() {
        pendingSecurity_ = RunSecurityAudit(securityCancel_);
        PostMessageW(hwnd_, WM_APP_SECURITY_DONE, 0, 0);
    });
}

bool MainWindow::HandleSecurityClick(const HitRect& hit) {
    switch (hit.kind) {
        case HitKind::SecurityRefresh:
            StartSecurityAudit();
            return true;
        case HitKind::SecuritySubTab:
            securitySub_ = static_cast<SecuritySubMode>(hit.indexA);
            securityScroll_ = 0.0f;
            InvalidateRect(hwnd_, nullptr, FALSE);
            return true;
        case HitKind::SecurityDetails:
            securityDetail_=securityDetail_==hit.indexA?-1:hit.indexA;
            InvalidateRect(hwnd_,nullptr,FALSE);
            return true;
        case HitKind::SecurityRemediate:
            if(securityScanning_ || securityDetail_!=hit.indexA)return true;
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(securityReport_.findings.size())) {
                auto& f = securityReport_.findings[hit.indexA];
                if(f.remediated || !f.canRemediate || securityReport_.governance.PolicyMutationBlocked())return true;
                std::wstring confirmMsg = std::wstring(sysclean::i18n::Text(L"将尝试更改选中的本地限制配置；请先确认设备确已解除组织管理。扫描结果不能证明策略恶意。继续？\n\n")) + f.title;
                if (!f.targetPath.empty()) {
                    confirmMsg += L"\n" + std::wstring(sysclean::i18n::Text(L"来源路径: ")) + f.targetPath;
                }
                if (!f.valueName.empty()) {
                    confirmMsg += L"\n" + std::wstring(sysclean::i18n::Text(L"键值: ")) + f.valueName;
                }
                if(sysclean::i18n::LocalizedMessageBox(hwnd_,
                    confirmMsg.c_str(),
                    sysclean::i18n::Text(L"确认本地配置更改"),MB_YESNO|MB_ICONWARNING|MB_DEFBUTTON2)!=IDYES)return true;
                std::wstring backupFile, err;
                bool ok=RemediateSecurityFinding(f, Engine::DefaultBackupDirectory(), backupFile, err);
                RecordOperation(L"安全修复",f.title,ok?L"完成":L"失败",ok,0,0,err,backupFile);
                if(ok){
                    securityStatus_ = sysclean::i18n::Text(L"已修复/解除: ") + f.title + (backupFile.empty() ? L"" : sysclean::i18n::Text(L"（已备份 .reg）"));
                } else {
                    securityStatus_ = sysclean::i18n::Text(L"无法修复: ") + err;
                }
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return true;
        default:
            return false;
    }
}

void MainWindow::DrawSecurityHeader(float w, float centerLeft, float centerRight) {
    (void)centerRight;
    float pad = DipWidth() < 1000.0f ? 16.0f : 24.0f;
    bool busy = securityScanning_;
    const wchar_t* ctaLabel = busy ? sysclean::i18n::Text(L"正在处理...") : sysclean::i18n::Text(L"开始安全体检");
    float ctaW = std::clamp(MeasureTextWidth(dwriteFactory_, fmtCenterBtn_, ctaLabel) + 32.0f, 148.0f, 240.0f);
    D2D1_RECT_F cta = D2D1::RectF(w - pad - ctaW, 20.0f, w - pad, 56.0f);
    DrawTextLine(sysclean::i18n::Text(L"权限与安全"), D2D1::RectF(centerLeft, 20.0f, cta.left - 16.0f, 56.0f), fmtPage_, palette_.textPrimary);
    int idx = static_cast<int>(hits_.size());
    if (!busy) hits_.push_back({cta, HitKind::SecurityRefresh, -1, -1});
    DrawButton(cta, ctaLabel, true, false, !busy && hoveredHit_ == idx, fmtCenterBtn_, busy);
}

void MainWindow::DrawSecuritySidebar(float h) { (void)h; }

void MainWindow::DrawSecurityInspector(float w, float h) {
    using sysclean::i18n::Text;
    float left = 0.0f;
    float padX = DipWidth() < 1000.0f ? 16.0f : 24.0f;
    float top = kHeaderHeight + 1.0f;
    float bottom = h - kStatusBarHeight;

    const struct { SecuritySubMode value; const wchar_t* label; } tabs[] = {
        {SecuritySubMode::InputHooks, L"按键、截图与 Hook"},
        {SecuritySubMode::BrowserOsPolicies, L"浏览器与系统限制"},
        {SecuritySubMode::RemotePersistence, L"远控、根证书与驻留"}};
    std::vector<const wchar_t*> tabLabels;
    for (const auto& t : tabs) tabLabels.push_back(Text(t.label));
    std::vector<float> tabWidths = AllocateTabWidths(dwriteFactory_, fmtBadge_, tabLabels, std::max(240.0f, w - padX * 2.0f));
    float tabX = padX;
    for (size_t ti = 0; ti < 3; ++ti) {
        D2D1_RECT_F rect = D2D1::RectF(tabX, top, tabX + tabWidths[ti], top + 40.0f);
        int idx = static_cast<int>(hits_.size());
        hits_.push_back({rect, HitKind::SecuritySubTab, static_cast<int>(tabs[ti].value), -1});
        DrawTab(rect, tabLabels[ti], securitySub_ == tabs[ti].value, hoveredHit_ == idx);
        tabX += tabWidths[ti];
    }
    top += 40.0f;

    D2D1_RECT_F tb = D2D1::RectF(left, top, w, top + kToolbarHeight);
    brush_->SetColor(palette_.windowBg.ToD2D());
    rt_->FillRectangle(tb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(left, tb.bottom), D2D1::Point2F(w, tb.bottom), brush_, 1.0f);

    AuditDimension activeDim = static_cast<AuditDimension>(static_cast<int>(securitySub_));
    size_t dimTotal = 0;
    size_t dimHigh = 0;
    for (const auto& f : securityReport_.findings) {
        if (f.dimension == activeDim && !f.remediated) {
            ++dimTotal;
            if (f.risk == AuditRisk::High) ++dimHigh;
        }
    }
    const wchar_t* title = (securitySub_ == SecuritySubMode::InputHooks) ? Text(L"按键、截图与 Hook 检测") :
                           (securitySub_ == SecuritySubMode::BrowserOsPolicies) ? Text(L"浏览器策略与系统限制") :
                           Text(L"远控、根证书与隐蔽驻留");

    float metaRight = w - padX;
    if (securityInitialized_ && !securityScanning_) {
        std::wstring summary = Text(L"共 ") + std::to_wstring(dimTotal) + Text(L" 项");
        if (dimHigh > 0) summary += L" · " + std::to_wstring(dimHigh) + L" " + Text(L"高风险");
        float sw = MeasureTextWidth(dwriteFactory_, fmtCaption_, summary.c_str()) + 8.0f;
        DrawTextLine(summary, D2D1::RectF(metaRight - sw, tb.top, metaRight, tb.bottom), fmtCaption_,
                     dimHigh > 0 ? palette_.deep : palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
        metaRight -= sw + 12.0f;
    }
    DrawTextLine(title, D2D1::RectF(left + padX, tb.top, metaRight, tb.bottom), fmtTitle_, palette_.textPrimary);

    D2D1_RECT_F view = D2D1::RectF(left, tb.bottom, w, bottom);
    rt_->PushAxisAlignedClip(view, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    float cardW = (w - left) - padX * 2.0f - 10.0f;
    float startY = view.top + 14.0f;
    float y = startY - securityScroll_;
    size_t shown = 0;

    if (activeDim == AuditDimension::BrowserAndOsPolicies) {
        const auto& g = securityReport_.governance;
        const bool managed = g.IsEnterpriseManaged();
        const bool uncertain = g.IsManagementUncertain();
        const wchar_t* overallLabel = managed ? Text(L"观察到组织管理信号")
                                    : uncertain ? Text(L"管理状态不完整/未知")
                                                : Text(L"未观察到明显组织管理信号");
        Color overallFg = managed ? palette_.moderate : (uncertain ? palette_.textSecondary : palette_.safe);
        Color overallBg = managed ? palette_.moderateSoft : (uncertain ? palette_.lockedSoft : palette_.safeSoft);

        std::wstring orgNote = Text(L"未发现组织管理信号，但这不能证明设备未受管理；存在策略也不能证明恶意。");
        std::wstring policyCountLine = std::wstring(Text(L"本次观察到浏览器策略值: ")) + std::to_wstring(securityReport_.browserPolicyCount);
        std::wstring verifyNote = Text(L"下方逐项显示观察值及来源路径；未验证所有策略是否生效。");
        float innerW = std::max(120.0f, cardW - 28.0f);
        float noteH1 = MeasureWrappedHeight(dwriteFactory_, fmtCaption_, orgNote, innerW, 18.0f);
        float noteH2 = MeasureWrappedHeight(dwriteFactory_, fmtCaption_, verifyNote, innerW, 18.0f);
        float colW = (innerW - 16.0f) * 0.5f;
        bool twoCol = colW >= 260.0f;
        float gridH = twoCol ? 56.0f : 108.0f;
        float govH = 42.0f + gridH + 10.0f + noteH1 + 24.0f + noteH2 + 14.0f;

        D2D1_RECT_F governanceCard = D2D1::RectF(left + padX, y, left + padX + cardW, y + govH);
        if (governanceCard.bottom >= view.top - 16.0f && governanceCard.top <= view.bottom + 16.0f) {
            FillRounded(governanceCard, 8.0f, palette_.cardBg);
            StrokeRounded(governanceCard, 8.0f, palette_.border, 1.0f);
            const float x = governanceCard.left + 14.0f;
            const float right = governanceCard.right - 14.0f;

            float opW = MeasurePillWidth(dwriteFactory_, fmtBadge_, overallLabel);
            std::wstring govTitle = Text(L"组织管理来源与观察结果");
            if (!g.domainOrOrgName.empty()) govTitle += std::wstring(Text(L" · 组织: ")) + g.domainOrOrgName;
            DrawTextLine(govTitle, D2D1::RectF(x, y + 10.0f, std::max(x + 120.0f, right - opW - 10.0f), y + 34.0f),
                         fmtBodyBold_, palette_.textPrimary);
            float opx = right;
            DrawPillBadge(opx, y + 22.0f, overallLabel, overallFg, overallBg, false);

            auto stateText = [&](bool known, bool observed) -> const wchar_t* {
                return Text(!known ? L"查询不完整／未知" : observed ? L"检测到" : L"未检测到");
            };
            auto drawSignal = [&](float sx, float sy, float sw, const wchar_t* label, bool known, bool observed) {
                const wchar_t* st = stateText(known, observed);
                Color sfg = !known ? palette_.textSecondary : (observed ? palette_.moderate : palette_.safe);
                Color sbg = !known ? palette_.lockedSoft : (observed ? palette_.moderateSoft : palette_.safeSoft);
                float spw = MeasurePillWidth(dwriteFactory_, fmtBadge_, st);
                DrawTextLine(label, D2D1::RectF(sx, sy, std::max(sx + 60.0f, sx + sw - spw - 8.0f), sy + 22.0f),
                             fmtCaption_, palette_.textSecondary);
                float px = sx + sw;
                DrawPillBadge(px, sy + 11.0f, st, sfg, sbg, false);
            };

            float gy = y + 42.0f;
            if (twoCol) {
                drawSignal(x, gy, colW, Text(L"AD 域: "), g.domainQueryKnown, g.isDomainJoined);
                drawSignal(x + colW + 16.0f, gy, colW, Text(L"Microsoft Entra ID / Azure AD: "), g.cloudJoinQueryKnown, g.isCloudDeviceJoined);
                drawSignal(x, gy + 28.0f, colW, Text(L"工作账户注册: "), g.cloudJoinQueryKnown, g.hasWorkAccount);
                drawSignal(x + colW + 16.0f, gy + 28.0f, colW, Text(L"MDM 注册表证据: "), g.mdmQueryKnown, g.isMdmEnrolled);
            } else {
                drawSignal(x, gy, innerW, Text(L"AD 域: "), g.domainQueryKnown, g.isDomainJoined);
                drawSignal(x, gy + 26.0f, innerW, Text(L"Microsoft Entra ID / Azure AD: "), g.cloudJoinQueryKnown, g.isCloudDeviceJoined);
                drawSignal(x, gy + 52.0f, innerW, Text(L"工作账户注册: "), g.cloudJoinQueryKnown, g.hasWorkAccount);
                drawSignal(x, gy + 78.0f, innerW, Text(L"MDM 注册表证据: "), g.mdmQueryKnown, g.isMdmEnrolled);
            }

            float ny = gy + gridH + 10.0f;
            DrawWrappedText(rt_, brush_, dwriteFactory_, orgNote, D2D1::RectF(x, ny, right, ny + noteH1 + 2.0f), fmtCaption_, palette_.textSecondary);
            ny += noteH1 + 6.0f;
            DrawTextLine(policyCountLine, D2D1::RectF(x, ny, right, ny + 20.0f), fmtCaption_, palette_.textPrimary);
            ny += 20.0f;
            DrawWrappedText(rt_, brush_, dwriteFactory_, verifyNote, D2D1::RectF(x, ny, right, ny + noteH2 + 2.0f), fmtCaption_, palette_.textMuted);
        }
        y += govH + 12.0f;
    }

    const std::wstring mgmtSourceText = securityReport_.governance.IsEnterpriseManaged()
                                            ? Text(L"观察到组织管理信号")
                                            : securityReport_.governance.IsManagementUncertain()
                                                  ? Text(L"管理状态不完整/未知")
                                                  : Text(L"未观察到明显组织管理信号");

    struct BadgeWidthCache {
        IDWriteFactory* factory = nullptr;
        sysclean::i18n::Language lang = sysclean::i18n::Language::Chinese;
        float riskHigh = 0.0f, riskNotice = 0.0f, riskInfo = 0.0f;
        float toggleExpand = 0.0f, toggleCollapse = 0.0f;
        float remBtn = 0.0f;
    };
    static BadgeWidthCache sBadgeCache;
    const auto curLang = sysclean::i18n::CurrentLanguage();
    if (sBadgeCache.factory != dwriteFactory_ || sBadgeCache.lang != curLang) {
        sBadgeCache.factory = dwriteFactory_;
        sBadgeCache.lang = curLang;
        sBadgeCache.riskHigh = MeasurePillWidth(dwriteFactory_, fmtBadge_, Text(L"高风险"));
        sBadgeCache.riskNotice = MeasurePillWidth(dwriteFactory_, fmtBadge_, Text(L"注意"));
        sBadgeCache.riskInfo = MeasurePillWidth(dwriteFactory_, fmtBadge_, Text(L"信息"));
        sBadgeCache.toggleExpand = std::clamp(MeasureTextWidth(dwriteFactory_, fmtBadge_, Text(L"详情")) + 24.0f, 68.0f, 110.0f);
        sBadgeCache.toggleCollapse = std::clamp(MeasureTextWidth(dwriteFactory_, fmtBadge_, Text(L"收起")) + 24.0f, 68.0f, 110.0f);
        sBadgeCache.remBtn = std::clamp(MeasureTextWidth(dwriteFactory_, fmtBadge_, Text(L"备份并解除")) + 26.0f, 112.0f, 188.0f);
    }

    const bool blocked = securityReport_.governance.PolicyMutationBlocked();
    const wchar_t* remLabel = Text(L"备份并解除");
    const float remW = sBadgeCache.remBtn;

    for (size_t i = 0; i < securityReport_.findings.size(); ++i) {
        const auto& f = securityReport_.findings[i];
        if (f.dimension != activeDim || f.remediated) continue;
        ++shown;
        const bool expanded = static_cast<int>(i) == securityDetail_;

        // Fast viewport cull for collapsed off-screen findings before creating any IDWriteTextLayout.
        if (!expanded && (y + 88.0f < view.top - 16.0f || y > view.bottom + 16.0f)) {
            y += 66.0f + 8.0f;
            continue;
        }

        const wchar_t* rLabel = f.risk == AuditRisk::High ? Text(L"高风险") : (f.risk == AuditRisk::Notice ? Text(L"注意") : Text(L"信息"));
        Color fg = f.risk == AuditRisk::High ? palette_.deep : (f.risk == AuditRisk::Notice ? palette_.moderate : palette_.accent);
        Color bg = f.risk == AuditRisk::High ? palette_.deepSoft : (f.risk == AuditRisk::Notice ? palette_.moderateSoft : palette_.accentSoft);

        const wchar_t* toggleText = Text(expanded ? L"收起" : L"详情");
        float toggleW = expanded ? sBadgeCache.toggleCollapse : sBadgeCache.toggleExpand;
        float riskPillW = f.risk == AuditRisk::High ? sBadgeCache.riskHigh
                        : (f.risk == AuditRisk::Notice ? sBadgeCache.riskNotice : sBadgeCache.riskInfo);
        float pillsW = riskPillW + 8.0f +
                       (f.categoryLabel.empty() ? 0.0f : (MeasurePillWidth(dwriteFactory_, fmtBadge_, f.categoryLabel.c_str()) + 8.0f));
        float titleArea = (cardW - 28.0f) - toggleW - 12.0f;
        bool stackTitle = (titleArea - pillsW) < 180.0f;
        float hdrH = stackTitle ? 88.0f : 66.0f;

        bool showRemBtn = !securityScanning_ && f.canRemediate && !f.remediated && !blocked;

        std::wstring obsLine, pathLine, effLine, mgmtLine;
        float detailH = 0.0f;
        float innerW = std::max(120.0f, cardW - 60.0f);
        float obsH = 0.0f, pathH = 0.0f, effH = 0.0f;
        if (expanded) {
            obsLine = std::wstring(Text(L"观察值: ")) + (f.detail.empty() ? Text(L"未提供") : f.detail);
            pathLine = std::wstring(Text(L"来源路径: ")) + (f.targetPath.empty() ? Text(L"未提供") : f.targetPath) +
                       (f.valueName.empty() ? L"" : (std::wstring(L"  /  ") + Text(L"键值: ") + f.valueName));
            effLine = std::wstring(Text(L"生效状态: ")) +
                      Text(f.remediated ? L"已处理，请重新检查。" : blocked ? L"受组织管理/未知状态保护" : L"仅查看，尚未验证实际生效");
            mgmtLine = std::wstring(Text(L"管理来源: ")) + mgmtSourceText;
            obsH = MeasureWrappedHeight(dwriteFactory_, fmtCaption_, obsLine, innerW, 18.0f);
            pathH = MeasureWrappedHeight(dwriteFactory_, fmtMono_, pathLine, innerW, 18.0f);
            effH = MeasureWrappedHeight(dwriteFactory_, fmtCaption_, effLine, showRemBtn ? std::max(120.0f, innerW - remW - 14.0f) : innerW, 18.0f);
            detailH = 12.0f + obsH + 6.0f + pathH + 8.0f + std::max(effH + 22.0f, showRemBtn ? 36.0f : 22.0f) + 14.0f;
        }
        float height = hdrH + detailH;

        D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + height);
        if (row.bottom >= view.top - 16.0f && row.top <= view.bottom + 16.0f) {
            FillRounded(row, 8.0f, palette_.cardBg);
            StrokeRounded(row, 8.0f, expanded ? palette_.accent : palette_.border, 1.0f);

            D2D1_RECT_F toggle = D2D1::RectF(row.right - 14.0f - toggleW, row.top + 16.0f, row.right - 14.0f, row.top + 48.0f);
            int detail = PushClippedHit(toggle, view, HitKind::SecurityDetails, static_cast<int>(i), -1);
            DrawButton(toggle, toggleText, false, false, detail >= 0 && hoveredHit_ == detail, fmtBadge_);

            float px = row.left + 14.0f;
            float pillCy = stackTitle ? (row.top + 19.0f) : (row.top + 21.0f);
            DrawPillBadge(px, pillCy, rLabel, fg, bg, true);
            if (!f.categoryLabel.empty()) {
                DrawPillBadge(px, pillCy, f.categoryLabel.c_str(), palette_.textSecondary, palette_.lockedSoft, true);
            }

            if (stackTitle) {
                DrawTextLine(f.title, D2D1::RectF(row.left + 14.0f, row.top + 34.0f, toggle.left - 12.0f, row.top + 56.0f),
                             fmtBodyBold_, palette_.textPrimary);
                DrawTextLine(f.detail.empty() ? f.targetPath : f.detail,
                             D2D1::RectF(row.left + 14.0f, row.top + 58.0f, row.right - 14.0f, row.top + 78.0f),
                             fmtCaption_, palette_.textMuted);
            } else {
                DrawTextLine(f.title, D2D1::RectF(px + 2.0f, row.top + 10.0f, toggle.left - 12.0f, row.top + 32.0f),
                             fmtBodyBold_, palette_.textPrimary);
                DrawTextLine(f.detail.empty() ? f.targetPath : f.detail,
                             D2D1::RectF(row.left + 14.0f, row.top + 36.0f, toggle.left - 12.0f, row.top + 56.0f),
                             fmtCaption_, palette_.textMuted);
            }

            if (expanded) {
                brush_->SetColor(palette_.divider.ToD2D());
                rt_->DrawLine(D2D1::Point2F(row.left + 14.0f, row.top + hdrH), D2D1::Point2F(row.right - 14.0f, row.top + hdrH), brush_, 1.0f);
                D2D1_RECT_F box = D2D1::RectF(row.left + 28.0f, row.top + hdrH + 6.0f, row.right - 12.0f, row.bottom - 8.0f);
                FillRounded(box, 6.0f, palette_.itemRowBg);
                brush_->SetColor(palette_.accent.ToD2D());
                rt_->DrawLine(D2D1::Point2F(row.left + 18.0f, box.top + 4.0f),
                              D2D1::Point2F(row.left + 18.0f, box.bottom - 4.0f), brush_, 2.5f);
                float dx = box.left + 10.0f;
                float dr = box.right - 10.0f;
                float dy = box.top + 6.0f;
                DrawWrappedText(rt_, brush_, dwriteFactory_, obsLine, D2D1::RectF(dx, dy, dr, dy + obsH + 2.0f), fmtCaption_, palette_.textPrimary);
                dy += obsH + 6.0f;
                DrawWrappedText(rt_, brush_, dwriteFactory_, pathLine, D2D1::RectF(dx, dy, dr, dy + pathH + 2.0f), fmtMono_, palette_.textSecondary);
                dy += pathH + 8.0f;
                float noteRight = showRemBtn ? (dr - remW - 14.0f) : dr;
                DrawWrappedText(rt_, brush_, dwriteFactory_, effLine, D2D1::RectF(dx, dy, noteRight, dy + effH + 2.0f), fmtCaption_, palette_.textSecondary);
                DrawTextLine(mgmtLine, D2D1::RectF(dx, dy + effH + 2.0f, noteRight, dy + effH + 22.0f), fmtCaption_, palette_.textMuted);
                if (showRemBtn) {
                    D2D1_RECT_F rb = D2D1::RectF(dr - remW, dy + 2.0f, dr, dy + 34.0f);
                    int ri = PushClippedHit(rb, view, HitKind::SecurityRemediate, static_cast<int>(i), -1);
                    DrawButton(rb, remLabel, false, false, ri >= 0 && hoveredHit_ == ri, fmtBadge_);
                }
            }
        }
        y += height + 8.0f;
    }

    if (securityScanning_ && shown == 0) {
        DrawTextLine(Text(L"正在扫描..."), D2D1::RectF(view.left + padX, y + 60.0f, view.right - padX, y + 96.0f),
                     fmtTitle_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_CENTER);
        y += 120.0f;
    } else if (shown == 0 && !securityInitialized_) {
        DrawTextLine(Text(L"尚未扫描，请先点击右上角“开始安全体检”"), D2D1::RectF(view.left + padX, y + 60.0f, view.right - padX, y + 96.0f),
                     fmtTitle_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
        y += 120.0f;
    } else if (shown == 0) {
        DrawTextLine(Text(L"当前审计维度未发现异常项目"), D2D1::RectF(view.left + padX, y + 48.0f, view.right - padX, y + 82.0f),
                     fmtTitle_, palette_.safe, DWRITE_TEXT_ALIGNMENT_CENTER);
        DrawTextLine(Text(L"未发现组织管理信号，但这不能证明设备未受管理；存在策略也不能证明恶意。"),
                     D2D1::RectF(view.left + padX, y + 84.0f, view.right - padX, y + 114.0f),
                     fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
        y += 124.0f;
    }

    securityContentH_ = (y + securityScroll_) - startY;
    float viewH = view.bottom - view.top;
    if (securityContentH_ > viewH) {
        float ratio = viewH / securityContentH_;
        float thumbH = std::max(32.0f, viewH * ratio);
        float maxScroll = securityContentH_ - viewH + 28.0f;
        float posRatio = maxScroll > 0.0f ? (securityScroll_ / maxScroll) : 0.0f;
        float ty = view.top + (viewH - thumbH) * std::clamp(posRatio, 0.0f, 1.0f);
        FillRounded(D2D1::RectF(w - 10.0f, ty + 2.0f, w - 4.0f, ty + thumbH - 2.0f), 3.0f, palette_.scrollThumb);
    }
    rt_->PopAxisAlignedClip();
}

} // namespace sysclean::ui
