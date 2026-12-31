#include "ui/main_window_internal.hpp"

#include <algorithm>
#include <cmath>

namespace sysclean::ui {

using namespace util;

void MainWindow::DrawScanProgressBoard(const D2D1_RECT_F& view, const ProgressEvent& prog) {
    float padX = 28.0f;
    float cardW = (view.right - view.left) - padX * 2.0f;
    float x = view.left + padX;
    float y = view.top + 22.0f-scrollOffset_;

    // Top summary card
    D2D1_RECT_F topCard = D2D1::RectF(x, y, x + cardW, y + 96.0f);
    FillRounded(topCard, 12.0f, palette_.cardBg);
    StrokeRounded(topCard, 12.0f, palette_.border, 1.0f);

    double pct = std::clamp(prog.progress01, 0.0, 1.0);
    std::wstring pctStr = std::to_wstring(static_cast<int>(pct * 100.0 + 0.5)) + L"%";
    DrawTextLine(pctStr, D2D1::RectF(topCard.left + 22.0f, topCard.top + 14.0f, topCard.left + 120.0f, topCard.top + 52.0f),
                 fmtHero_, palette_.accent);
    DrawTextLine(prog.phase, D2D1::RectF(topCard.left + 118.0f, topCard.top + 16.0f, topCard.right - 160.0f, topCard.top + 40.0f),
                 fmtTitle_, palette_.textPrimary);
    DrawTextLine(sysclean::i18n::Text(L"已发现 ") + FormatBytes(prog.liveBytes),
                 D2D1::RectF(topCard.right - 160.0f, topCard.top + 16.0f, topCard.right - 22.0f, topCard.top + 40.0f),
                 fmtRightBody_, palette_.accent, DWRITE_TEXT_ALIGNMENT_TRAILING);
    DrawTextLine(prog.currentTarget,
                 D2D1::RectF(topCard.left + 118.0f, topCard.top + 40.0f, topCard.right - 22.0f, topCard.top + 58.0f),
                 fmtMono_, palette_.textMuted);

    D2D1_RECT_F track = D2D1::RectF(topCard.left + 22.0f, topCard.top + 68.0f, topCard.right - 22.0f, topCard.top + 78.0f);
    FillRounded(track, 5.0f, palette_.trackBg);
    float tw = track.right - track.left;
    D2D1_RECT_F fill = D2D1::RectF(track.left, track.top,
                                   track.left + static_cast<float>(tw * std::max(0.03, pct)), track.bottom);
    FillRounded(fill, 5.0f, palette_.accent);

    y = topCard.bottom + 14.0f;

    // 7-category live status rows
    for (int i = 0; i < static_cast<int>(CategoryId::Count); ++i) {
        auto catId = static_cast<CategoryId>(i);
        const auto& meta = GetCategoryMeta(catId);
        D2D1_RECT_F row = D2D1::RectF(x, y, x + cardW, y + 48.0f);
        uint8_t st = prog.categoryState[i];
        FillRounded(row, 8.0f, st == 1 ? palette_.cardActiveBg : palette_.cardBg);
        StrokeRounded(row, 8.0f, st == 1 ? palette_.accent : palette_.border, 1.0f);

        DrawCategoryIcon(catId, D2D1::RectF(row.left + 14.0f, row.top + 13.0f, row.left + 34.0f, row.top + 35.0f), palette_.categoryColors[i]);
        DrawTextLine(sysclean::i18n::Display(meta.title), D2D1::RectF(row.left + 44.0f, row.top, row.left + 230.0f, row.bottom), fmtBodyBold_, palette_.textPrimary);

        if (st == 2) {
            DrawTextLine(sysclean::i18n::Text(L"✓ 搜索完成"), D2D1::RectF(row.left + 230.0f, row.top, row.right - 190.0f, row.bottom), fmtCaption_, palette_.safe);
            std::wstring res = FormatBytes(prog.categoryBytes[i]) + L" · " + FormatCount(prog.categoryItems[i]) + sysclean::i18n::Text(L" 项");
            DrawTextLine(res, D2D1::RectF(row.right - 190.0f, row.top, row.right - 18.0f, row.bottom),
                         fmtRightBody_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_TRAILING);
        } else if (st == 1) {
            DrawTextLine(sysclean::i18n::Text(L"⟳ 正在搜索..."), D2D1::RectF(row.left + 230.0f, row.top, row.right - 18.0f, row.bottom), fmtBodyBold_, palette_.accent);
        } else {
            DrawTextLine(sysclean::i18n::Text(L"○ 等待中"), D2D1::RectF(row.left + 230.0f, row.top, row.right - 18.0f, row.bottom), fmtCaption_, palette_.textMuted);
        }
        y += 54.0f;
    }
    contentHeight_ = y + scrollOffset_ - view.top;
}

void MainWindow::DrawCleanProgressCard(const D2D1_RECT_F& view, const ProgressEvent& prog) {
    float padX = 28.0f;
    float cardW = (view.right - view.left) - padX * 2.0f;
    float x = view.left + padX;
    float y = view.top + 46.0f;

    D2D1_RECT_F card = D2D1::RectF(x, y, x + cardW, y + 168.0f);
    FillRounded(card, 14.0f, palette_.cardBg);
    StrokeRounded(card, 14.0f, palette_.borderStrong, 1.0f);

    double pct = std::clamp(prog.progress01, 0.0, 1.0);
    std::wstring pctStr = std::to_wstring(static_cast<int>(pct * 100.0 + 0.5)) + L"%";
    Color progColor = cleaningUseRecycleBin_ ? palette_.accent : palette_.safe;
    DrawTextLine(pctStr, D2D1::RectF(card.left + 26.0f, card.top + 20.0f, card.left + 130.0f, card.top + 60.0f),
                 fmtHero_, progColor);
    DrawTextLine((cleaningUseRecycleBin_ ? sysclean::i18n::Text(L"已移入回收站 ") : sysclean::i18n::Text(L"已释放 ")) + FormatBytes(prog.liveBytes),
                 D2D1::RectF(card.right - 260.0f, card.top + 24.0f, card.right - 26.0f, card.top + 56.0f),
                 fmtTitle_, progColor, DWRITE_TEXT_ALIGNMENT_TRAILING);

    D2D1_RECT_F track = D2D1::RectF(card.left + 26.0f, card.top + 72.0f, card.right - 26.0f, card.top + 84.0f);
    FillRounded(track, 6.0f, palette_.trackBg);
    float tw = track.right - track.left;
    D2D1_RECT_F bar = D2D1::RectF(track.left, track.top,
                                  track.left + static_cast<float>(tw * std::max(0.03, pct)), track.bottom);
    FillRounded(bar, 6.0f, progColor);
    float sweepSpan = std::max(40.0f, bar.right - bar.left);
    float sweepX = track.left + std::fmod(animPhase_ * 160.0f, sweepSpan);
    D2D1_RECT_F glow = D2D1::RectF(sweepX, track.top, std::min(bar.right, sweepX + 64.0f), track.bottom);
    if (glow.right > glow.left) FillRounded(glow, 6.0f, Color{1, 1, 1, 0.26f});

    std::wstring countInfo = sysclean::i18n::Text(L"已处理项目：") + FormatCount(prog.processedCount) + L" / " + FormatCount(prog.totalCount) + sysclean::i18n::Text(L" 项");
    DrawTextLine(countInfo, D2D1::RectF(card.left + 26.0f, card.top + 98.0f, card.right - 26.0f, card.top + 118.0f),
                 fmtBodyBold_, palette_.textPrimary);
    DrawTextLine(prog.phase, D2D1::RectF(card.left + 26.0f, card.top + 120.0f, card.right - 26.0f, card.top + 138.0f),
                 fmtCaption_, palette_.textSecondary);
    DrawTextLine(prog.currentTarget, D2D1::RectF(card.left + 26.0f, card.top + 139.0f, card.right - 26.0f, card.top + 157.0f),
                 fmtMono_, palette_.textMuted);

    contentHeight_ = (card.bottom + 24.0f) - view.top;
}

void MainWindow::DrawRuleCard(size_t ri, int catColorIdx, float left, float cardW, float& y,
                              const D2D1_RECT_F& view, std::wstring_view qLower) {
    const auto& rule = report_.rules[ri];
    EnsureCleanerViewCache();
    const auto& rc = cleanerViewCache_.rules[ri];
    const auto& visibleIdxs = rc.visibleIndices;
    bool autoExpandedBySearch = (!qLower.empty() && !rc.selfMatches && !visibleIdxs.empty());
    bool isExpanded = showSelected_ || rule.expanded || autoExpandedBySearch;
    const bool ruleDisabled = rule.lockedByPrivilege || scanIncomplete_;

    size_t expandCount = isExpanded ? visibleIdxs.size() : 0;
    float expandH = isExpanded ? (expandCount * kRuleItemHeight + 8) : 0;
    float totalCardH = kRuleCardHeight + expandH;

    D2D1_RECT_F cardRect = D2D1::RectF(left, y, left + cardW, y + totalCardH);
    D2D1_RECT_F hdrRect = D2D1::RectF(cardRect.left, cardRect.top, cardRect.right, cardRect.top + kRuleCardHeight);

    if (cardRect.bottom >= view.top - 20.0f && cardRect.top <= view.bottom + 20.0f) {
        FillRounded(cardRect, 10.0f, palette_.cardBg);
        StrokeRounded(cardRect, 10.0f, palette_.border, 1.0f);

        // Left category color accent strip
        if (catColorIdx >= 0 && catColorIdx < static_cast<int>(CategoryId::Count)) {
            FillRounded(D2D1::RectF(cardRect.left + 1.0f, cardRect.top + 12.0f, cardRect.left + 4.5f, cardRect.bottom - 12.0f),
                        2.0f, palette_.categoryColors[catColorIdx]);
        }

        int hdrHit = -1;
        int cbHit = -1;
        if (hdrRect.bottom > view.top && hdrRect.top < view.bottom) {
            D2D1_RECT_F cb = D2D1::RectF(hdrRect.left + 15.0f, hdrRect.top + 25.0f,
                                         hdrRect.left + 33.0f, hdrRect.top + 43.0f);
            hdrHit = PushClippedHit(hdrRect, view, HitKind::RuleHeader, static_cast<int>(ri), -1);
            if (!ruleDisabled) {
                cbHit = PushClippedHit(cb, view, HitKind::RuleCheckbox, static_cast<int>(ri), -1);
            }

            if (hdrHit >= 0 && hoveredHit_ == hdrHit) {
                FillRounded(hdrRect, 10.0f, palette_.cardHoverBg);
            }
            const size_t visSel = rc.visibleSelectedCount;
            int chk = (visibleIdxs.empty() || visSel == 0) ? 0 : (visSel == visibleIdxs.size() ? 2 : 1);
            DrawCheckbox(cb, chk, ruleDisabled, !ruleDisabled && cbHit >= 0 && hoveredHit_ == cbHit);
        }

        float tx = hdrRect.left + 46.0f;
        float titleW = std::max(0.f, cardW - 354.f);
        DrawTextLine(rule.name, D2D1::RectF(tx, hdrRect.top + 11.0f, tx + titleW, hdrRect.top + 34.0f),
                     fmtBodyBold_, palette_.textPrimary);

        float px = hdrRect.right - 296.0f;
        if (rule.lockedByPrivilege) {
            DrawPillBadge(px, hdrRect.top + 22.0f, sysclean::i18n::Text(L"需管理员权限"), palette_.locked, palette_.lockedSoft, false);
        } else if (rule.risk == RiskLevel::Safe) {
            DrawPillBadge(px, hdrRect.top + 22.0f, sysclean::i18n::Text(L"安全推荐"), palette_.safe, palette_.safeSoft, false);
        } else if (rule.risk == RiskLevel::Moderate) {
            DrawPillBadge(px, hdrRect.top + 22.0f, sysclean::i18n::Text(L"建议确认"), palette_.moderate, palette_.moderateSoft, false);
        } else {
            DrawPillBadge(px, hdrRect.top + 22.0f, sysclean::i18n::Text(L"系统深层"), palette_.deep, palette_.deepSoft, false);
        }

        DrawTextLine(rule.description, D2D1::RectF(tx, hdrRect.top + 35.0f, hdrRect.right - 252.0f, hdrRect.top + 56.0f),
                     fmtCaption_, palette_.textMuted);

        uint64_t rBytes = rule.TotalBytes();
        DrawTextLine(rBytes > 0 ? FormatBytes(rBytes) : (ItemCountLabel(rule.items.size())),
                     D2D1::RectF(hdrRect.right - 162.0f, hdrRect.top + 12.0f, hdrRect.right - 34.0f, hdrRect.top + 36.0f),
                     fmtRightBody_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_TRAILING);
        DrawTextLine(FormatRuleSummary(rule),
                     D2D1::RectF(hdrRect.right - 242.0f, hdrRect.top + 36.0f, hdrRect.right - 34.0f, hdrRect.top + 56.0f),
                     fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);

        float chx = hdrRect.right - 18.0f;
        float chy = hdrRect.top + 34.0f;
        brush_->SetColor(palette_.textMuted.ToD2D());
        if (isExpanded) {
            rt_->DrawLine(D2D1::Point2F(chx - 5, chy - 2), D2D1::Point2F(chx, chy + 3), brush_, 1.6f);
            rt_->DrawLine(D2D1::Point2F(chx, chy + 3), D2D1::Point2F(chx + 5, chy - 2), brush_, 1.6f);
        } else {
            rt_->DrawLine(D2D1::Point2F(chx - 2, chy - 5), D2D1::Point2F(chx + 3, chy), brush_, 1.6f);
            rt_->DrawLine(D2D1::Point2F(chx + 3, chy), D2D1::Point2F(chx - 2, chy + 5), brush_, 1.6f);
        }

        if (isExpanded) {
            brush_->SetColor(palette_.divider.ToD2D());
            rt_->DrawLine(D2D1::Point2F(cardRect.left + 12.0f, hdrRect.bottom),
                          D2D1::Point2F(cardRect.right - 12.0f, hdrRect.bottom), brush_, 1.0f);

            float iy = hdrRect.bottom + 4.0f;
            const float guideTop = iy;
            size_t first=static_cast<size_t>(std::max(0.f,(view.top-iy)/kRuleItemHeight));
            iy+=first*kRuleItemHeight;
            float guideBot = iy;
            for (size_t vi = first; vi < expandCount && iy<view.bottom; ++vi) {
                size_t ii = visibleIdxs[vi];
                const auto& item = rule.items[ii];
                D2D1_RECT_F row = D2D1::RectF(cardRect.left + 28.0f, iy, cardRect.right - 10.0f, iy + kRuleItemHeight);
                if (row.bottom > view.top && row.top < view.bottom) {
                    D2D1_RECT_F icb = D2D1::RectF(row.left + 10.0f, row.top + 10.0f, row.left + 26.0f, row.top + 26.0f);
                    int rHit = PushClippedHit(row, view, HitKind::ItemRow, static_cast<int>(ri), static_cast<int>(ii));
                    int cHit = -1;
                    if (!ruleDisabled) {
                        cHit = PushClippedHit(D2D1::RectF(row.left+2,row.top+2,row.left+34,row.bottom-2), view, HitKind::ItemCheckbox, static_cast<int>(ri), static_cast<int>(ii));
                    }

                    bool canOpenFs = (item.actionKind == ItemActionKind::RemoveFile ||
                                      item.actionKind == ItemActionKind::DeleteDirectoryTree ||
                                      item.actionKind == ItemActionKind::ClearDirectoryContents);
                    int oHit = -1;
                    D2D1_RECT_F openBtn = D2D1::RectF(row.right - 36.0f, row.top + 2.0f, row.right - 4.0f, row.bottom - 2.0f);
                    if (canOpenFs) {
                        oHit = PushClippedHit(openBtn, view, HitKind::ItemOpenFolder, static_cast<int>(ri), static_cast<int>(ii));
                    }

                    FillRounded(row, 6.0f, ((rHit >= 0 && hoveredHit_ == rHit) || (cHit >= 0 && hoveredHit_ == cHit) || (oHit >= 0 && hoveredHit_ == oHit))
                                                ? palette_.itemRowHoverBg : palette_.itemRowBg);
                    DrawCheckbox(icb, item.selected ? 2 : 0, ruleDisabled, !ruleDisabled && cHit >= 0 && hoveredHit_ == cHit);

                    const float end = row.right - 148.f;
                    const float detailWidth = cardW >= 980.f && !item.detail.empty() ? 236.f : 0.f;
                    DrawTextLine(item.path, D2D1::RectF(icb.right+10.f,row.top,end-detailWidth,row.bottom),
                                 fmtMono_, palette_.textPrimary);
                    if (detailWidth > 0)
                        DrawTextLine(item.detail, D2D1::RectF(end-detailWidth+16.f,row.top,end,row.bottom),
                                     fmtCaption_, palette_.textMuted);
                    if (canOpenFs || item.sizeBytes > 0) {
                        DrawTextLine(FormatBytes(item.sizeBytes),
                                     D2D1::RectF(row.right - 140.0f, row.top, row.right - 40.0f, row.bottom),
                                     fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                    }
                    if (canOpenFs) {
                        DrawTextLine(L"↗", openBtn, fmtCenterBtn_,
                                     (oHit >= 0 && hoveredHit_ == oHit) ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
                    }
                    guideBot = std::max(guideBot, row.bottom - 4.0f);
                }
                iy += kRuleItemHeight;
            }
            if (guideBot > guideTop) {
                brush_->SetColor(palette_.divider.ToD2D());
                rt_->DrawLine(D2D1::Point2F(cardRect.left + 20.0f, guideTop),
                              D2D1::Point2F(cardRect.left + 20.0f, guideBot), brush_, 1.5f);
            }
        }
    }

    y += totalCardH + kRuleGap;
}

void MainWindow::DrawInspector(float w, float h) {
    if(phase_==AppPhase::Idle){ DrawScope(w,h);return; }
    bool results=phase_==AppPhase::Ready && !report_.rules.empty();
    if(results) DrawBatch(w,h);
    float left = 0;
    float top = kHeaderHeight + 1.0f;
    float bottom = h - kStatusBarHeight - (results?64:0);

    // Toolbar
    D2D1_RECT_F tb = D2D1::RectF(left, top, w, top + kToolbarHeight);
    brush_->SetColor(palette_.windowBg.ToD2D());
    rt_->FillRectangle(tb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(left, tb.bottom), D2D1::Point2F(w, tb.bottom), brush_, 1.0f);

    const bool english = i18n::CurrentLanguage()==i18n::Language::English;
    if(results){
    float searchLeft = DipWidth()<1000?16:24;
    const float actionsWidth = english ? 430.f : 392.f;
    const float searchRight = searchLeft + std::clamp(w - 2*searchLeft - actionsWidth - 212.f,240.f,360.f);
    {
        D2D1_RECT_F sbox = D2D1::RectF(searchLeft, tb.top + 8, searchRight, tb.bottom - 8);
        hits_.push_back({sbox, HitKind::SearchBox, -1, -1});
        FillRounded(sbox, 7.0f, palette_.cardBg);
        StrokeRounded(sbox, 7.0f, searchFocused_ ? palette_.accent : palette_.borderStrong, searchFocused_ ? 1.5f : 1.0f);

        // Magnifying glass vector icon
        float mx = sbox.left + 14.0f;
        float my = (sbox.top + sbox.bottom) * 0.5f;
        brush_->SetColor(searchFocused_ ? palette_.accent.ToD2D() : palette_.textMuted.ToD2D());
        rt_->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(mx - 1.0f, my - 1.0f), 4.6f, 4.6f), brush_, 1.5f);
        rt_->DrawLine(D2D1::Point2F(mx + 2.4f, my + 2.4f), D2D1::Point2F(mx + 6.0f, my + 6.0f), brush_, 1.5f);

        float textRight = searchQuery_.empty() ? (sbox.right - 10.0f) : (sbox.right - 26.0f);
        D2D1_RECT_F textRect = D2D1::RectF(sbox.left + 26.0f, sbox.top, textRight, sbox.bottom);
        if (searchQuery_.empty()) {
            DrawTextLine(sysclean::i18n::Text(english && textRect.right-textRect.left < 240.f ? L"搜索名称或路径 (Ctrl+F)" : L"搜索名称 / 路径 / 后缀 (Ctrl+F)"), textRect, fmtCaption_, palette_.textMuted);
        } else {
            DrawTextLine(searchQuery_, textRect, fmtBody_, palette_.textPrimary);
            D2D1_RECT_F clrBtn = D2D1::RectF(sbox.right - 24.0f, sbox.top + 3.0f, sbox.right - 3.0f, sbox.bottom - 3.0f);
            int cIdx = static_cast<int>(hits_.size());
            hits_.push_back({clrBtn, HitKind::SearchClearButton, -1, -1});
            DrawTextLine(L"×", clrBtn, fmtCenterBtn_, hoveredHit_ == cIdx ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
        }

        // Caret
        if (searchFocused_ && caretVisible_) {
            float caretX = textRect.left;
            if (!searchQuery_.empty()) {
                IDWriteTextLayout* layout = nullptr;
                if (SUCCEEDED(dwriteFactory_->CreateTextLayout(searchQuery_.c_str(), static_cast<UINT32>(searchQuery_.size()),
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

    float x=searchRight+8;
    auto toolbarButton=[&](float width,const wchar_t* label,HitKind kind,bool disabled=false){
        D2D1_RECT_F r{x,tb.top+9,x+width,tb.bottom-9};
        DrawButton(r,label,false,false,!disabled && hoveredHit_==int(hits_.size()),fmtBadge_,disabled);
        if(!disabled) hits_.push_back({r,kind});
        x+=width+8;
    };
    const bool inlineActions = w-x-searchLeft >= actionsWidth+156.f;
    const float categoryWidth = std::min(196.f,w-x-searchLeft-(inlineActions ? actionsWidth+8.f : 0.f));
    toolbarButton(categoryWidth,selectedCategory_<0?sysclean::i18n::Text(L"全部分类"):sysclean::i18n::Text(GetCategoryMeta(CategoryId(selectedCategory_)).title),HitKind::CategoryMenu,false);
    if(inlineActions) {
        toolbarButton(100,sysclean::i18n::Text(L"仅选安全"),HitKind::ToolbarSafeAll,scanIncomplete_);
        toolbarButton(english?112:100,sysclean::i18n::Text(L"全选当前"),HitKind::ToolbarCatAll,scanIncomplete_);
        toolbarButton(68,sysclean::i18n::Text(L"反选"),HitKind::ToolbarInvert,scanIncomplete_);
        toolbarButton(english?118:92,sysclean::i18n::Text(L"取消全选"),HitKind::ToolbarCatNone,scanIncomplete_);
    }
    } else tb.bottom=top;
    D2D1_RECT_F view = D2D1::RectF(left, tb.bottom, w, bottom);
    rt_->PushAxisAlignedClip(view, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    if (phase_ == AppPhase::Scanning) {
        ProgressEvent prog;
        {
            std::lock_guard<std::mutex> lk(progressMutex_);
            prog = progress_;
        }
        DrawScanProgressBoard(view, prog);
        rt_->PopAxisAlignedClip();
        return;
    }

    if (phase_ == AppPhase::Cleaning) {
        ProgressEvent prog;
        {
            std::lock_guard<std::mutex> lk(progressMutex_);
            prog = progress_;
        }
        DrawCleanProgressCard(view, prog);
        rt_->PopAxisAlignedClip();
        return;
    }

    float y = view.top + 14.0f - scrollOffset_;
    float padX = 20.0f;
    float cardW = (w - left) - padX * 2.0f - 8.0f;
    float startY = view.top + 14.0f;
    std::wstring qLower = ToLowerTrim(searchQuery_);

    // Post-clean summary banner
    if (hasCleanSummary_) {
        bool hasIssues = (lastClean_.errorsCount > 0 ||
                          lastClean_.itemsSkippedLocked > 0 ||
                          lastClean_.itemsSkippedUnsupported > 0 ||
                          lastClean_.itemsSkippedProtectedAtClean > 0 ||
                          lastClean_.itemsSkippedChanged > 0);
        Color bannerBg = (lastClean_.cancelled || hasIssues) ? palette_.moderateSoft : palette_.safeSoft;
        Color bannerFg = (lastClean_.cancelled || hasIssues) ? palette_.moderate : palette_.safe;

        D2D1_RECT_F banner = D2D1::RectF(left + padX, y, left + padX + cardW, y + 60.0f);
        FillRounded(banner, 10.0f, bannerBg);
        StrokeRounded(banner, 10.0f, bannerFg, 1.0f);

        std::wstring summary = lastClean_.cancelled
                                   ? sysclean::i18n::Text(L"⚠ 本次清理已取消：")
                                   : (hasIssues ? sysclean::i18n::Text(L"⚠ 本次清理部分完成：") : sysclean::i18n::Text(L"✓ 本次清理完成："));
        if (english) summary += L" ";
        const float summaryRight = banner.right - (lastClean_.registryBackupFile.empty() ? 44.f : english ? 214.f : 170.f);
        bool addedMetric = false;
        if (lastClean_.bytesFreed > 0 || lastClean_.itemsCleaned > 0) {
            summary += sysclean::i18n::Text(L"释放 ") + FormatBytes(lastClean_.bytesFreed) +
                       L"（" + FormatCount(lastClean_.itemsCleaned) + sysclean::i18n::Text(L" 项）");
            addedMetric = true;
        }
        if (lastClean_.bytesRecycled > 0 || lastClean_.itemsRecycled > 0) {
            if (addedMetric) summary += L"，";
            summary += sysclean::i18n::Text(L"移入回收站 ") + FormatBytes(lastClean_.bytesRecycled) +
                       L"（" + FormatCount(lastClean_.itemsRecycled) + sysclean::i18n::Text(L" 项）");
            addedMetric = true;
        }
        if (lastClean_.bytesEstimatedFreed > 0) {
            if (addedMetric) summary += L"，";
            summary += sysclean::i18n::Text(L"预计可释放 ") + FormatBytes(lastClean_.bytesEstimatedFreed);
            addedMetric = true;
        }
        if (!addedMetric) {
            summary += sysclean::i18n::Text(L"未处理任何项目");
        }
        if (lastClean_.itemsSkippedProtectedAtClean > 0) {
            summary += sysclean::i18n::Text(L"，保护跳过 ") + FormatCount(lastClean_.itemsSkippedProtectedAtClean) + sysclean::i18n::Text(L" 项");
        }
        if (lastClean_.itemsSkippedChanged > 0) {
            summary += sysclean::i18n::Text(L"，文件已变化跳过 ") + FormatCount(lastClean_.itemsSkippedChanged) + sysclean::i18n::Text(L" 项");
        }
        if (lastClean_.itemsSkippedLocked > 0) {
            summary += sysclean::i18n::Text(L"，跳过占用 ") + FormatCount(lastClean_.itemsSkippedLocked) + sysclean::i18n::Text(L" 项");
        }
        if (lastClean_.itemsSkippedUnsupported > 0) {
            summary += sysclean::i18n::Text(L"，不支持/超长路径 ") + FormatCount(lastClean_.itemsSkippedUnsupported) + sysclean::i18n::Text(L" 项");
        }
        if (lastClean_.errorsCount > 0) {
            summary += sysclean::i18n::Text(L"，失败 ") + FormatCount(lastClean_.errorsCount) + sysclean::i18n::Text(L" 项");
        }
        DrawTextLine(summary, D2D1::RectF(banner.left + 16.0f, banner.top + 8.0f, summaryRight, banner.top + 32.0f),
                     fmtBodyBold_, bannerFg);

        std::wstring subTip;
        if (lastClean_.cancelled) {
            subTip = sysclean::i18n::Text(L"操作已取消，未处理项目已保留在下方列表（共 ") + FormatCount(report_.TotalDiscoveredItems()) + sysclean::i18n::Text(L" 项）");
        } else if (report_.rules.empty() && !hasIssues) {
            subTip = sysclean::i18n::Text(L"所有已选项目已清理完毕，可点击右上角重新搜索扫描");
        } else if (hasIssues) {
            subTip = sysclean::i18n::Text(L"未完成或跳过的条目已保留在下方列表（共 ") + FormatCount(report_.TotalDiscoveredItems()) + sysclean::i18n::Text(L" 项），请检查后处理");
        } else {
            subTip = sysclean::i18n::Text(L"下方保留其余 ") + FormatCount(report_.TotalDiscoveredItems()) + sysclean::i18n::Text(L" 项未清理条目，可继续多选清理");
        }
        DrawTextLine(subTip, D2D1::RectF(banner.left + 16.0f, banner.top + 32.0f, summaryRight, banner.top + 52.0f),
                     fmtCaption_, palette_.textSecondary);

        if (!lastClean_.registryBackupFile.empty()) {
            D2D1_RECT_F bkpLink = D2D1::RectF(summaryRight + 4.f, banner.top + 14.f, banner.right - 44.f, banner.top + 46.f);
            int blIdx = PushClippedHit(bkpLink, view, HitKind::StatusBackupLink, -1, -1);
            DrawButton(bkpLink, sysclean::i18n::Text(L"查看注册表备份"), false, false, blIdx >= 0 && hoveredHit_ == blIdx, fmtBadge_);
        }
        D2D1_RECT_F closeBtn = D2D1::RectF(banner.right - 36.0f, banner.top + 16.0f, banner.right - 10.0f, banner.top + 44.0f);
        int clIdx = PushClippedHit(closeBtn, view, HitKind::DismissCleanBanner, -1, -1);
        DrawTextLine(L"×", closeBtn, fmtCenterBtn_, (clIdx >= 0 && hoveredHit_ == clIdx) ? palette_.textPrimary : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
        y += 72.0f;
    }

    size_t renderedRules = 0;
    EnsureCleanerViewCache();

    if (selectedCategory_ < 0) {
        // Grouped by CategoryId (0..6) with collapsible Category Section Headers
        for (int ci = 0; ci < static_cast<int>(CategoryId::Count); ++ci) {
            const auto& catRuleIdxs = cleanerViewCache_.catRules[ci];
            if (catRuleIdxs.empty()) continue;

            auto catId = static_cast<CategoryId>(ci);
            const auto& meta = GetCategoryMeta(catId);
            D2D1_RECT_F sec = D2D1::RectF(left + padX, y, left + padX + cardW, y + kCategorySectionHeight);
            if (sec.bottom >= view.top - 20.0f && sec.top <= view.bottom + 20.0f) {
                FillRounded(sec, 8.0f, palette_.sidebarBg);
                StrokeRounded(sec, 8.0f, palette_.divider, 1.0f);

                const size_t eligible = cleanerViewCache_.catEligible[ci];
                const size_t checked = cleanerViewCache_.catChecked[ci];
                const bool catDisabled = !eligible || scanIncomplete_;

                int secHit = PushClippedHit(sec, view, HitKind::CategorySectionToggle, ci, -1);
                D2D1_RECT_F cb = D2D1::RectF(sec.left + 12.0f, sec.top + 13.0f, sec.left + 30.0f, sec.top + 31.0f);
                int cbHit = -1;
                if (!catDisabled) {
                    cbHit = PushClippedHit(cb, view, HitKind::CategoryCheckbox, ci, -1);
                }
                if (secHit >= 0 && hoveredHit_ == secHit) {
                    FillRounded(sec, 8.0f, palette_.cardHoverBg);
                }

                DrawCheckbox(cb, !checked ? 0 : (checked == eligible ? 2 : 1), catDisabled, !catDisabled && cbHit >= 0 && hoveredHit_ == cbHit);
                DrawCategoryIcon(catId, D2D1::RectF(cb.right + 8.0f, sec.top + 11.0f, cb.right + 28.0f, sec.top + 33.0f), palette_.categoryColors[ci]);
                DrawTextLine(sysclean::i18n::Display(meta.title), D2D1::RectF(cb.right + 34.0f, sec.top, sec.right - 364.f, sec.bottom),
                             fmtTitle_, palette_.textPrimary);

                std::wstring metrics = sysclean::i18n::Text(L"已选 ") + FormatBytes(report_.CategorySelectedBytes(catId)) + sysclean::i18n::Text(L" / 共 ") +
                                       FormatBytes(report_.CategoryTotalBytes(catId)) + L" · " +
                                       ItemCountLabel(report_.CategoryItemCount(catId));
                DrawTextLine(metrics, D2D1::RectF(sec.right - 352.f, sec.top, sec.right - 34.0f, sec.bottom),
                             fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);

                float chx = sec.right - 18.0f;
                float chy = sec.top + 22.0f;
                brush_->SetColor(palette_.textMuted.ToD2D());
                if (showSelected_ || !categoryCollapsed_[ci]) {
                    rt_->DrawLine(D2D1::Point2F(chx - 5, chy - 2), D2D1::Point2F(chx, chy + 3), brush_, 1.6f);
                    rt_->DrawLine(D2D1::Point2F(chx, chy + 3), D2D1::Point2F(chx + 5, chy - 2), brush_, 1.6f);
                } else {
                    rt_->DrawLine(D2D1::Point2F(chx - 2, chy - 5), D2D1::Point2F(chx + 3, chy), brush_, 1.6f);
                    rt_->DrawLine(D2D1::Point2F(chx + 3, chy), D2D1::Point2F(chx - 2, chy + 5), brush_, 1.6f);
                }
            }
            const float secBottom = sec.bottom;
            y += kCategorySectionHeight + 8.0f;

            if (showSelected_ || !categoryCollapsed_[ci] || !qLower.empty()) {
                for (size_t ri : catRuleIdxs) {
                    ++renderedRules;
                    DrawRuleCard(ri, ci, left + padX + 18.0f, cardW - 18.0f, y, view, qLower);
                }
                const float guideBottom = y - kRuleGap;
                if (guideBottom > secBottom + 2.0f) {
                    brush_->SetColor(palette_.divider.ToD2D());
                    rt_->DrawLine(D2D1::Point2F(left + padX + 8.0f, secBottom),
                                  D2D1::Point2F(left + padX + 8.0f, guideBottom), brush_, 2.0f);
                }
            } else {
                renderedRules += catRuleIdxs.size();
            }
            y += 6.0f;
        }
    } else {
        for (size_t ri = 0; ri < report_.rules.size(); ++ri) {
            if (!cleanerViewCache_.rules[ri].visibleInView) continue;
            ++renderedRules;
            DrawRuleCard(ri, selectedCategory_, left + padX, cardW, y, view, qLower);
        }
    }

    contentHeight_ = (y + scrollOffset_) - startY;

    if (renderedRules == 0) {
        std::wstring emptyMsg = scanIncomplete_ ? sysclean::i18n::Text(L"扫描已取消，结果不完整，请重新扫描。")
            : !report_.protectionError.empty()?report_.protectionError
            : showSelected_?sysclean::i18n::Text(L"当前没有已选项目。")
            : report_.itemsSkippedProtected && report_.rules.empty()?sysclean::i18n::Text(L"所有匹配项均受保护。")
            : !qLower.empty()
                                    ? (sysclean::i18n::Text(L"未找到包含 \"") + searchQuery_ + sysclean::i18n::Text(L"\" 的可清理项"))
                                    : sysclean::i18n::Text(L"当前范围未发现可清理项目。");
        DrawTextLine(emptyMsg, D2D1::RectF(view.left + 20.0f, view.top + 120.0f, view.right - 20.0f, view.top + 160.0f),
                     fmtTitle_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
    }

    // Slim scrollbar thumb
    float viewH = view.bottom - view.top;
    if (contentHeight_ > viewH) {
        float ratio = viewH / contentHeight_;
        float thumbH = std::max(32.0f, viewH * ratio);
        float maxScroll = contentHeight_ - viewH + 28.0f;
        float posRatio = maxScroll > 0.0f ? (scrollOffset_ / maxScroll) : 0.0f;
        float ty = view.top + (viewH - thumbH) * std::clamp(posRatio, 0.0f, 1.0f);
        FillRounded(D2D1::RectF(w - 10.0f, ty + 2.0f, w - 4.0f, ty + thumbH - 2.0f), 3.0f, palette_.scrollThumb);
    }

    rt_->PopAxisAlignedClip();
}

} // namespace sysclean::ui
