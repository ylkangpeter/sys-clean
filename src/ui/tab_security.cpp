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
        case HitKind::SecurityRemediate:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(securityReport_.findings.size())) {
                auto& f = securityReport_.findings[hit.indexA];
                if(!f.canRemediate || securityReport_.governance.PolicyMutationBlocked())return true;
                if(sysclean::i18n::LocalizedMessageBox(hwnd_,
                    (std::wstring(sysclean::i18n::Text(L"将尝试更改选中的本地限制配置；请先确认设备确已解除组织管理。扫描结果不能证明策略恶意。继续？\n\n"))+f.title).c_str(),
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
    if (securityScanning_) {
        DrawTextLine(sysclean::i18n::Text(L"正在体检按键 Hook、浏览器策略与远控驻留..."), D2D1::RectF(centerLeft, 24.0f, centerRight, 48.0f), fmtTitle_, palette_.textPrimary);
        D2D1_RECT_F track = D2D1::RectF(centerLeft, 68.0f, centerRight, 76.0f);
        FillRounded(track, 4.0f, palette_.trackBg);
        FillRounded(D2D1::RectF(track.left, track.top, track.left + (track.right - track.left) * 0.65f, track.bottom), 4.0f, palette_.accent);
    } else {
        size_t hi = securityReport_.HighRiskCount();
        Color hc = hi > 0 ? palette_.deep : palette_.safe;
        std::wstring hero = hi > 0 ? (sysclean::i18n::Text(L"发现 ") + std::to_wstring(hi) + sysclean::i18n::Text(L" 项高风险")) : sysclean::i18n::Text(L"未见高风险篡改");
        DrawTextLine(hero, D2D1::RectF(centerLeft, 18.0f, centerRight, 52.0f), fmtHero_, hc);
        const auto& g=securityReport_.governance;
        std::wstring gov=g.IsEnterpriseManaged()?sysclean::i18n::Text(L"观察到组织管理信号（策略只读）"):
            g.IsManagementUncertain()?sysclean::i18n::Text(L"组织管理状态未确认（策略只读）"):
            sysclean::i18n::Text(L"本次检测未发现组织管理信号（非完整证明）");
        DrawTextLine(gov, D2D1::RectF(centerLeft, 55.0f, centerRight, 76.0f), fmtCaption_, palette_.textSecondary);
    }

    D2D1_RECT_F cta = D2D1::RectF(w - 22.0f - 192.0f, 22.0f, w - 22.0f, 62.0f);
    int idx = static_cast<int>(hits_.size());
    hits_.push_back({cta, HitKind::SecurityRefresh, -1, -1});
    DrawButton(cta, securityScanning_ ? sysclean::i18n::Text(L"正在体检...") : sysclean::i18n::Text(L"开始安全体检"), true, false, hoveredHit_ == idx, fmtCenterBtn_, securityScanning_);
}

void MainWindow::DrawSecuritySidebar(float h) {
    D2D1_RECT_F sb = D2D1::RectF(0.0f, kHeaderHeight + 1.0f, kSidebarWidth, h - kStatusBarHeight);
    brush_->SetColor(palette_.sidebarBg.ToD2D());
    rt_->FillRectangle(sb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(kSidebarWidth, kHeaderHeight), D2D1::Point2F(kSidebarWidth, h - kStatusBarHeight), brush_, 1.0f);

    float y = kHeaderHeight + 16.0f;
    // Governance card
    D2D1_RECT_F gCard = D2D1::RectF(12.0f, y, kSidebarWidth - 12.0f, y + 60.0f);
    const auto& governance=securityReport_.governance;
    bool ent=governance.PolicyMutationBlocked();
    FillRounded(gCard, 8.0f, ent ? palette_.accentSoft : palette_.safeSoft);
    StrokeRounded(gCard, 8.0f, ent ? palette_.accent : palette_.safe, 1.0f);
    DrawTextLine(governance.IsEnterpriseManaged()?sysclean::i18n::Text(L"观察到组织管理信号"):governance.IsManagementUncertain()?sysclean::i18n::Text(L"管理状态未确认"):sysclean::i18n::Text(L"未发现管理信号"), D2D1::RectF(gCard.left + 14, gCard.top + 8, gCard.right - 14, gCard.top + 28),
                 fmtBodyBold_, ent ? palette_.accent : palette_.safe);
    DrawTextLine(ent?sysclean::i18n::Text(L"只读；不修改组织策略"):sysclean::i18n::Text(L"检测不代表策略恶意"),
                 D2D1::RectF(gCard.left + 14, gCard.top + 30, gCard.right - 14, gCard.top + 50), fmtCaption_, palette_.textSecondary);
    y += 72.0f;

    struct DimSpec { SecuritySubMode m; AuditDimension d; const wchar_t* title; };
    const DimSpec dims[3] = {
        {SecuritySubMode::InputHooks, AuditDimension::InputAndHooks, sysclean::i18n::Text(L"按键、截图与 Hook")},
        {SecuritySubMode::BrowserOsPolicies, AuditDimension::BrowserAndOsPolicies, sysclean::i18n::Text(L"浏览器与系统限制")},
        {SecuritySubMode::RemotePersistence, AuditDimension::RemoteCertsAndPersistence, sysclean::i18n::Text(L"远控、根证书与驻留")}
    };
    for (int i = 0; i < 3; ++i) {
        D2D1_RECT_F card = D2D1::RectF(12.0f, y, kSidebarWidth - 12.0f, y + 54.0f);
        bool active = (securitySub_ == dims[i].m);
        int idx = static_cast<int>(hits_.size());
        hits_.push_back({card, HitKind::SecuritySubTab, static_cast<int>(dims[i].m), -1});
        FillRounded(card, 8.0f, active ? palette_.cardActiveBg : (hoveredHit_ == idx ? palette_.cardHoverBg : palette_.cardBg));
        if (active) FillRounded(D2D1::RectF(card.left + 2, card.top + 10, card.left + 5.5f, card.bottom - 10), 2.0f, palette_.accent);
        DrawTextLine(dims[i].title, D2D1::RectF(card.left + 16, card.top + 8, card.right - 56, card.top + 30), fmtBodyBold_, palette_.textPrimary);
        DrawTextLine(std::to_wstring(securityReport_.CountByDimension(dims[i].d)) + sysclean::i18n::Text(L" 项"),
                     D2D1::RectF(card.right - 64, card.top, card.right - 12, card.bottom),
                     fmtRightBody_, active ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
        y += 62.0f;
    }
}

void MainWindow::DrawSecurityInspector(float w, float h) {
    float left = kSidebarWidth + 1.0f;
    float top = kHeaderHeight + 1.0f;
    float bottom = h - kStatusBarHeight;

    D2D1_RECT_F tb = D2D1::RectF(left, top, w, top + kToolbarHeight);
    brush_->SetColor(palette_.windowBg.ToD2D());
    rt_->FillRectangle(tb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(left, tb.bottom), D2D1::Point2F(w, tb.bottom), brush_, 1.0f);

    AuditDimension activeDim = static_cast<AuditDimension>(static_cast<int>(securitySub_));
    const wchar_t* title = (securitySub_ == SecuritySubMode::InputHooks) ? sysclean::i18n::Text(L"注入 DLL、全局热键抢占、剪贴板与键位映射") :
                           (securitySub_ == SecuritySubMode::BrowserOsPolicies) ? sysclean::i18n::Text(L"浏览器“由贵组织管理”、系统限制与 Defender 排除项") :
                           sysclean::i18n::Text(L"远控服务、活跃外联 TCP、Root CA 证书、PAC/IFEO/WMI");
    DrawTextLine(title, D2D1::RectF(left + 20.0f, tb.top, w - 20.0f, tb.bottom), fmtTitle_, palette_.textPrimary);

    D2D1_RECT_F view = D2D1::RectF(left, tb.bottom, w, bottom);
    rt_->PushAxisAlignedClip(view, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    float padX = 20.0f;
    float cardW = (w - left) - padX * 2.0f - 8.0f;
    float startY = view.top + 14.0f;
    float y = startY - securityScroll_;
    size_t shown = 0;

    if(activeDim==AuditDimension::BrowserAndOsPolicies){
        const auto& g=securityReport_.governance;
        D2D1_RECT_F governanceCard=D2D1::RectF(left+padX,y,left+padX+cardW,y+192.0f);
        if(governanceCard.bottom>=view.top && governanceCard.top<=view.bottom){
            FillRounded(governanceCard,8.0f,palette_.cardBg);
            StrokeRounded(governanceCard,8.0f,palette_.border,1.0f);
            const float x=governanceCard.left+14.0f, right=governanceCard.right-14.0f;
            auto line=[&](float offset,const std::wstring& text){DrawTextLine(text,D2D1::RectF(x,y+offset,right,y+offset+20.0f),fmtCaption_,palette_.textSecondary);};
            auto state=[&](bool known,bool observed){
                return sysclean::i18n::Text(!known?L"查询不完整／未知":observed?L"检测到":L"未检测到");
            };
            DrawTextLine(sysclean::i18n::Text(L"组织管理来源与观察结果"),D2D1::RectF(x,y+8,right,y+32),fmtBodyBold_,palette_.textPrimary);
            line(34,std::wstring(sysclean::i18n::Text(L"AD 域: "))+state(g.domainQueryKnown,g.isDomainJoined));
            line(54,std::wstring(sysclean::i18n::Text(L"Microsoft Entra ID / Azure AD: "))+state(g.cloudJoinQueryKnown,g.isCloudDeviceJoined));
            line(74,std::wstring(sysclean::i18n::Text(L"工作账户注册: "))+state(g.cloudJoinQueryKnown,g.hasWorkAccount));
            line(94,std::wstring(sysclean::i18n::Text(L"MDM 注册表证据: "))+state(g.mdmQueryKnown,g.isMdmEnrolled));
            line(114,sysclean::i18n::Text(L"可能管理：应用部署、浏览器/系统策略、网络、证书与安全配置；这不是实际限制清单。"));
            line(134,std::wstring(sysclean::i18n::Text(L"本次观察到浏览器策略值: "))+std::to_wstring(securityReport_.browserPolicyCount));
            line(154,sysclean::i18n::Text(L"下方逐项显示观察值及来源路径；未验证所有策略是否生效。"));
        }
        y+=202.0f;
    }

    for (size_t i = 0; i < securityReport_.findings.size(); ++i) {
        const auto& f = securityReport_.findings[i];
        if (f.dimension != activeDim || f.remediated) continue;
        ++shown;
        D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 76.0f);
        if (row.bottom >= view.top - 16 && row.top <= view.bottom + 16) {
            FillRounded(row, 8.0f, palette_.cardBg);
            StrokeRounded(row, 8.0f, f.risk == AuditRisk::High ? palette_.deep : palette_.border, 1.0f);

            Color fg = f.risk == AuditRisk::High ? palette_.deep : (f.risk == AuditRisk::Notice ? palette_.moderate : palette_.accent);
            Color bg = f.risk == AuditRisk::High ? palette_.deepSoft : (f.risk == AuditRisk::Notice ? palette_.moderateSoft : palette_.accentSoft);
            const wchar_t* rLabel = f.risk == AuditRisk::High ? sysclean::i18n::Text(L"高风险") : (f.risk == AuditRisk::Notice ? sysclean::i18n::Text(L"注意") : sysclean::i18n::Text(L"信息"));

            float px = row.left + 14.0f;
            DrawPillBadge(px, row.top + 20.0f, rLabel, fg, bg, true);
            DrawPillBadge(px, row.top + 20.0f, f.categoryLabel.c_str(), palette_.textSecondary, palette_.lockedSoft, true);

            DrawTextLine(f.title, D2D1::RectF(px + 2.0f, row.top + 8, row.right - 120, row.top + 30), fmtBodyBold_, palette_.textPrimary);
            DrawTextLine(f.detail.empty() ? f.targetPath : f.detail, D2D1::RectF(row.left + 14, row.top + 34, row.right - 120, row.top + 52),
                         fmtCaption_, palette_.textMuted);

            if(!f.targetPath.empty())DrawTextLine(f.targetPath+(f.valueName.empty()?L"":L"  /  "+f.valueName),
                D2D1::RectF(row.left+14,row.top+53,row.right-120,row.top+72),fmtMono_,palette_.textMuted);

            if (f.canRemediate && !securityReport_.governance.PolicyMutationBlocked()) {
                D2D1_RECT_F rb = D2D1::RectF(row.right - 102, row.top + 16, row.right - 14, row.bottom - 16);
                int ri = PushClippedHit(rb, view, HitKind::SecurityRemediate, static_cast<int>(i), -1);
                DrawButton(rb, sysclean::i18n::Text(L"备份并解除"), false, false, ri >= 0 && hoveredHit_ == ri, fmtBadge_);
            }
        }
        y += 82.0f;
    }

    if (shown == 0 && !securityScanning_) {
        DrawTextLine(sysclean::i18n::Text(L"当前审计维度未发现异常项目"), D2D1::RectF(view.left + 20, y+80, view.right - 20, y+120),
                     fmtTitle_, palette_.safe, DWRITE_TEXT_ALIGNMENT_CENTER);
    }

    securityContentH_ = (y + securityScroll_) - startY;
    rt_->PopAxisAlignedClip();
}

} // namespace sysclean::ui
