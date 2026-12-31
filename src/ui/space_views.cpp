#include "ui/main_window_internal.hpp"
#include "engine/policy.hpp"
#include "engine/visual.hpp"

#include <shellapi.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>

namespace sysclean::ui {

using namespace util;

#include "ui/space/space_helpers.inc"

#include "ui/space/space_header.inc"

void MainWindow::DrawSpaceInspector(float w, float h) {
    const float padX = DipWidth() < 1000.0f ? 16.0f : 20.0f;
    const float left = 0.0f;
    const float top = kHeaderHeight + 150.0f;
    const float bottom = h - kStatusBarHeight;
    auto& cache = spaceCache_;

    auto measureBtn = [&](const std::wstring& s, float minW = 58.0f, float maxW = 190.0f) {
        return std::clamp(space_ui::MeasureTextW(dwriteFactory_, fmtBadge_, s, 260.0f) + 20.0f, minW, maxW);
    };

    // Toolbar: Up + Breadcrumbs + mode-specific right actions
    D2D1_RECT_F tb = D2D1::RectF(left, top, w, top + kToolbarHeight);
    brush_->SetColor(palette_.windowBg.ToD2D());
    rt_->FillRectangle(tb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(left, tb.bottom), D2D1::Point2F(w, tb.bottom), brush_, 1.0f);

    const std::wstring upLbl = sysclean::i18n::Text(L"← 上级");
    const float upW = measureBtn(upLbl, 62.0f, 110.0f);
    D2D1_RECT_F upBtn = D2D1::RectF(left + padX, tb.top + 11.0f, left + padX + upW, tb.bottom - 11.0f);
    const bool canUp = (!diffTree_.nodes.empty() && currentDiffNode_ != 0 && spaceViewMode_ != 2);
    int upIdx = static_cast<int>(hits_.size());
    if (canUp) hits_.push_back({upBtn, HitKind::SpaceUpDir, -1, -1});
    DrawButton(upBtn, upLbl.c_str(), false, false, canUp && hoveredHit_ == upIdx, fmtBadge_, !canUp);

    // Right-aligned toolbar actions
    float rightX = w - padX;
    auto pushRightBtn = [&](const std::wstring& label, HitKind kind, bool active, bool disabled = false, int argA = -1, float minW = 58.0f) {
        float bw = measureBtn(label, minW, 180.0f);
        D2D1_RECT_F r = D2D1::RectF(rightX - bw, tb.top + 11.0f, rightX, tb.bottom - 11.0f);
        int hi = static_cast<int>(hits_.size());
        if (!disabled) hits_.push_back({r, kind, argA, -1});
        DrawButton(r, label.c_str(), active, false, !disabled && hoveredHit_ == hi, fmtBadge_, disabled);
        rightX = r.left - 6.0f;
        return r;
    };

    if (spaceViewMode_ == 0) {
        pushRightBtn(sysclean::i18n::Text(L"当前大小"), HitKind::SpaceSortSize, spaceSort_ == SpaceSort::SizeDesc, diffTree_.nodes.empty());
        pushRightBtn(sysclean::i18n::Text(L"▼ 减少最多"), HitKind::SpaceSortShrink, spaceSort_ == SpaceSort::ShrinkAsc, diffTree_.nodes.empty());
        pushRightBtn(sysclean::i18n::Text(L"▲ 增长最快"), HitKind::SpaceSortGrowth, spaceSort_ == SpaceSort::GrowthDesc, diffTree_.nodes.empty());
    } else if (spaceViewMode_ == 1) {
        const bool canOpen = cache.selectedIsValid;
        pushRightBtn(sysclean::i18n::Text(L"打开所在目录"), HitKind::SpaceOpenSelectedDir, false, !canOpen, -1, 86.0f);
        if (w >= 1080.0f) {
            std::wstring spLbl = std::wstring(sysclean::i18n::Text(L"分栏比例")) + L" " + std::to_wstring(spaceSplitPct_) + L"%";
            pushRightBtn(spLbl, HitKind::SpaceSplitRatioMenu, false, false, -1, 88.0f);
        }
        pushRightBtn(sysclean::i18n::Text(L"差异着色"), HitKind::SpaceToggleTreemapDiff, spaceTreemapDiff_, !diffTree_.hasBaseline);
    } else {
        if (spaceGrowthSource_ >= 0) {
            pushRightBtn(sysclean::i18n::Text(L"清除来源筛选"), HitKind::SpaceGrowthClearSource, false, false, -1, 90.0f);
        }
        std::wstring filtLbl = std::wstring(sysclean::i18n::Text(L"筛选: ")) + space_ui::GrowthFilterLabel(spaceGrowthFilter_);
        pushRightBtn(filtLbl, HitKind::SpaceGrowthFilterMenu, spaceGrowthFilter_ != 0, !diffTree_.hasBaseline, -1, 88.0f);
        pushRightBtn(sysclean::i18n::Text(L"高级阈值"), HitKind::SpaceGrowthThrToggle, spaceGrowthThrOpen_, !diffTree_.hasBaseline, -1, 84.0f);
    }

    // Breadcrumbs (hidden in Growth mode, replaced by current baseline title)
    float bx = upBtn.right + 10.0f;
    float breadLimit = rightX - 8.0f;
    if (spaceViewMode_ == 2) {
        std::wstring gTitle = sysclean::i18n::Text(L"异常增长");
        if (diffTree_.hasBaseline && diffTree_.oldTimestampUnix > 0 && diffTree_.newTimestampUnix > 0) {
            gTitle += L" · " + space_ui::FormatShortDate(diffTree_.oldTimestampUnix) + L" → " +
                      space_ui::FormatShortDate(diffTree_.newTimestampUnix);
        }
        DrawTextLine(gTitle, D2D1::RectF(bx, tb.top, breadLimit, tb.bottom), fmtBodyBold_, palette_.textPrimary);
    } else if (!diffTree_.nodes.empty() && bx < breadLimit) {
        auto chain = diffTree_.BuildBreadcrumbChain(currentDiffNode_);
        for (size_t i = 0; i < chain.size(); ++i) {
            uint32_t nodeIdx = chain[i];
            std::wstring label = (i == 0) ? diffTree_.rootPath : diffTree_.nodes[nodeIdx].name;
            float estW = std::min(150.0f, std::max(32.0f, space_ui::MeasureTextW(dwriteFactory_, fmtCaption_, label, 180.0f) + 14.0f));
            if (bx + estW > breadLimit) {
                DrawTextLine(L"…", D2D1::RectF(bx, tb.top, breadLimit, tb.bottom), fmtCaption_, palette_.textMuted);
                break;
            }
            D2D1_RECT_F seg = D2D1::RectF(bx, tb.top + 12.0f, bx + estW, tb.bottom - 12.0f);
            int bIdx = static_cast<int>(hits_.size());
            hits_.push_back({seg, HitKind::SpaceBreadcrumb, static_cast<int>(nodeIdx), -1});
            if (hoveredHit_ == bIdx) FillRounded(seg, 5.0f, palette_.cardHoverBg);
            DrawTextLine(label, seg, i + 1 == chain.size() ? fmtBodyBold_ : fmtCaption_,
                         i + 1 == chain.size() ? palette_.accent : palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_CENTER);
            bx = seg.right;
            if (i + 1 < chain.size() && bx + 14.0f < breadLimit) {
                DrawTextLine(L"›", D2D1::RectF(bx, tb.top, bx + 12.0f, tb.bottom), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
                bx += 12.0f;
            }
        }
    }

    D2D1_RECT_F view = D2D1::RectF(left, tb.bottom, w, bottom);
    rt_->PushAxisAlignedClip(view, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    if (spaceScanning_) {
        SpaceScanProgress progress;
        { std::lock_guard<std::mutex> lock(spaceProgressMutex_); progress = spaceProgress_; }
        D2D1_RECT_F card = D2D1::RectF(view.left + padX, view.top + 20.0f, view.right - padX, view.top + 146.0f);
        FillRounded(card, 8.0f, palette_.cardBg);
        StrokeRounded(card, 8.0f, palette_.border, 1.0f);
        DrawTextLine(sysclean::i18n::Text(L"正在扫描空间快照…"), D2D1::RectF(card.left + 18.0f, card.top + 16.0f, card.right - 18.0f, card.top + 44.0f), fmtTitle_, palette_.textPrimary);
        D2D1_RECT_F track = D2D1::RectF(card.left + 18.0f, card.top + 54.0f, card.right - 18.0f, card.top + 62.0f);
        FillRounded(track, 4.0f, palette_.trackBg);
        float tw = track.right - track.left;
        float barW = std::max(60.0f, tw * 0.28f);
        float offset = std::fmod(animPhase_ * 140.0f, std::max(40.0f, tw - barW));
        FillRounded(D2D1::RectF(track.left + offset, track.top, track.left + offset + barW, track.bottom), 4.0f, palette_.accent);
        std::wstring stats = sysclean::i18n::Text(L"已扫描 ") + FormatCount(static_cast<size_t>(progress.filesScanned)) +
                             sysclean::i18n::Text(L" 文件 · ") + FormatCount(static_cast<size_t>(progress.dirsScanned)) +
                             sysclean::i18n::Text(L" 目录 · ") + FormatBytes(progress.bytesScanned);
        DrawTextLine(stats, D2D1::RectF(card.left + 18.0f, card.top + 74.0f, card.right - 18.0f, card.top + 96.0f), fmtBody_, palette_.textSecondary);
        DrawTextLine(progress.currentDir, D2D1::RectF(card.left + 18.0f, card.top + 100.0f, card.right - 18.0f, card.top + 124.0f), fmtMono_, palette_.textMuted);
        spaceContentHeight_ = 0.0f;
        rt_->PopAxisAlignedClip();
        return;
    }

    if (diffTree_.nodes.empty()) {
        float cx = (view.left + view.right) * 0.5f;
        float cy = (view.top + view.bottom) * 0.5f - 20.0f;
        DrawTextLine(sysclean::i18n::Text(L"建立首次磁盘空间快照"),
                     D2D1::RectF(view.left + 32.0f, cy - 48.0f, view.right - 32.0f, cy - 18.0f),
                     fmtTitle_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_CENTER);
        DrawTextLine(sysclean::i18n::Text(L"将高速多线程扫描目标目录的完整层级与 >=8MB 大文件，供日后一键比对增减根因"),
                     D2D1::RectF(view.left + 32.0f, cy - 14.0f, view.right - 32.0f, cy + 10.0f),
                     fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
        std::wstring btnLbl = sysclean::i18n::Text(L"立即新建空间快照");
        float bw = std::clamp(space_ui::MeasureTextW(dwriteFactory_, fmtCenterBtn_, btnLbl, 300.0f) + 36.0f, 180.0f, 280.0f);
        D2D1_RECT_F btn = D2D1::RectF(cx - bw * 0.5f, cy + 22.0f, cx + bw * 0.5f, cy + 62.0f);
        int bIdx = static_cast<int>(hits_.size());
        hits_.push_back({btn, HitKind::SpaceStartSnapshot, -1, -1});
        DrawButton(btn, btnLbl.c_str(), true, false, hoveredHit_ == bIdx, fmtCenterBtn_);
        spaceContentHeight_ = 0.0f;
        rt_->PopAxisAlignedClip();
        return;
    }

    const float viewW = w - padX * 2.0f - 8.0f;
    const float startY = view.top + 12.0f;
    float y = startY - spaceScrollOffset_;


#include "ui/space/space_treemap_view.inc"

#include "ui/space/space_growth_view.inc"

    // =========================================================================
    // MODE 0: DETAIL LIST (Improved bilingual & narrow-window layout)
    // =========================================================================
    else {
        // Single-snapshot baseline notice
        if (!diffTree_.hasBaseline) {
            D2D1_RECT_F notice = D2D1::RectF(left + padX, y, left + padX + viewW, y + 44.0f);
            if (notice.bottom >= view.top && notice.top <= view.bottom) {
                FillRounded(notice, 8.0f, palette_.moderateSoft);
                StrokeRounded(notice, 8.0f, palette_.moderate, 0.8f);
                const std::wstring bLbl = sysclean::i18n::Text(L"创建基线快照");
                float bw = measureBtn(bLbl, 108.0f, 180.0f);
                D2D1_RECT_F btn = D2D1::RectF(notice.right - 10.0f - bw, notice.top + 8.0f, notice.right - 10.0f, notice.bottom - 8.0f);
                int bi = PushClippedHit(btn, view, HitKind::SpaceStartSnapshot, -1, -1);
                DrawButton(btn, bLbl.c_str(), false, false, bi >= 0 && hoveredHit_ == bi, fmtBadge_);
                DrawTextLine(sysclean::i18n::Text(L"当前仅有一份快照，请再创建一份以建立对比基线。"),
                             D2D1::RectF(notice.left + 12.0f, notice.top, btn.left - 10.0f, notice.bottom), fmtCaption_, palette_.textPrimary);
            }
            y += 52.0f;
        }

        // Hotspots Quick-Jump Strip
        if (diffTree_.hasBaseline && (!diffTree_.topGrowthHotspots.empty() || !diffTree_.topShrinkHotspots.empty())) {
            D2D1_RECT_F strip = D2D1::RectF(left + padX, y, left + padX + viewW, y + 60.0f);
            if (strip.bottom >= view.top && strip.top <= view.bottom) {
                FillRounded(strip, 8.0f, palette_.cardBg);
                StrokeRounded(strip, 8.0f, palette_.border, 1.0f);
                DrawTextLine(sysclean::i18n::Text(L"根因热点速跳"),
                             D2D1::RectF(strip.left + 14.0f, strip.top + 6.0f, strip.right - 14.0f, strip.top + 24.0f),
                             fmtCaption_, palette_.textMuted);

                float hx = strip.left + 14.0f;
                float hy = strip.top + 26.0f;
                auto drawChip = [&](const DiffHotspot& hs, bool isGrowth) {
                    std::wstring txt = (isGrowth ? L"▲ " : L"▼ ") + hs.relativePath + L"  " + FormatSignedBytes(hs.deltaBytes);
                    if (txt.size() > 38) txt = space_ui::MiddleEllipsis(txt, 36);
                    float cw = std::min(280.0f, std::max(120.0f, space_ui::MeasureTextW(dwriteFactory_, fmtCaption_, txt, 300.0f) + 18.0f));
                    if (hx + cw > strip.right - 12.0f) return;
                    D2D1_RECT_F cr = D2D1::RectF(hx, hy, hx + cw, hy + 24.0f);
                    int hi = PushClippedHit(cr, view, HitKind::SpaceJumpHotspot, static_cast<int>(hs.diffNodeIdx), -1);
                    FillRounded(cr, 6.0f, isGrowth ? palette_.deepSoft : palette_.safeSoft);
                    if (hi >= 0 && hoveredHit_ == hi) StrokeRounded(cr, 6.0f, isGrowth ? palette_.deep : palette_.safe, 1.0f);
                    DrawTextLine(txt, D2D1::RectF(cr.left + 8.0f, cr.top, cr.right - 8.0f, cr.bottom),
                                 fmtCaption_, isGrowth ? palette_.deep : palette_.safe);
                    hx += cw + 8.0f;
                };
                for (size_t i = 0; i < std::min<size_t>(2, diffTree_.topGrowthHotspots.size()); ++i)
                    drawChip(diffTree_.topGrowthHotspots[i], true);
                for (size_t i = 0; i < std::min<size_t>(2, diffTree_.topShrinkHotspots.size()); ++i)
                    drawChip(diffTree_.topShrinkHotspots[i], false);
            }
            y += 70.0f;
        }

        // Gather & sort children of currentDiffNode_ (cached in spaceCache_)
        const auto& curNode = diffTree_.nodes[currentDiffNode_];
        std::wstring scKey = std::to_wstring(currentDiffNode_) + L"|" +
                             std::to_wstring(static_cast<int>(spaceSort_)) + L"|" +
                             std::to_wstring(diffTree_.nodes.size()) + L"|" +
                             std::to_wstring(curNode.children.size()) + L"|" +
                             std::to_wstring(diffTree_.newTimestampUnix) + L"|" +
                             std::to_wstring(diffTree_.oldTimestampUnix);
        if (cache.sortedChildrenKey != scKey) {
            cache.sortedChildren = curNode.children;
            std::sort(cache.sortedChildren.begin(), cache.sortedChildren.end(), [&](uint32_t a, uint32_t b) {
                const auto& na = diffTree_.nodes[a];
                const auto& nb = diffTree_.nodes[b];
                if (spaceSort_ == SpaceSort::GrowthDesc) return na.deltaBytes > nb.deltaBytes;
                if (spaceSort_ == SpaceSort::ShrinkAsc) return na.deltaBytes < nb.deltaBytes;
                return na.newBytes > nb.newBytes;
            });
            cache.sortedChildrenKey = std::move(scKey);
        }
        const auto& children = cache.sortedChildren;

        int64_t maxAbsDelta = 1;
        uint64_t parentNewTotal = std::max<uint64_t>(1, curNode.newBytes);
        for (uint32_t ci : children) {
            int64_t ad = diffTree_.nodes[ci].deltaBytes < 0 ? -diffTree_.nodes[ci].deltaBytes : diffTree_.nodes[ci].deltaBytes;
            if (ad > maxAbsDelta) maxAbsDelta = ad;
        }

        const bool showBars = (viewW >= 780.0f);
        const float colDeltaW = 88.0f;
        const float colSizeW = (viewW >= 620.0f) ? 132.0f : 86.0f;
        const float colActW = 30.0f;

        for (uint32_t ci : children) {
            const auto& dn = diffTree_.nodes[ci];
            D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + viewW, y + 48.0f);
            if (row.bottom >= view.top - 16.0f && row.top <= view.bottom + 16.0f) {
                int rIdx = PushClippedHit(row, view, HitKind::SpaceSelectRow, static_cast<int>(ci), -1);
                D2D1_RECT_F openBtn = D2D1::RectF(row.right - 34.0f, row.top + 10.0f, row.right - 8.0f, row.bottom - 10.0f);
                int oIdx = -1;
                if (!dn.isSmallFilesAggregate && space_ui::IsPotentialLocalPath(diffTree_.BuildFullPath(ci))) {
                    oIdx = PushClippedHit(openBtn, view, HitKind::SpaceOpenExplorer, static_cast<int>(ci), -1);
                }
                FillRounded(row, 8.0f,
                            (spaceSelectedNode_ == static_cast<int>(ci)) ? palette_.cardActiveBg
                            : ((rIdx >= 0 && hoveredHit_ == rIdx) || (oIdx >= 0 && hoveredHit_ == oIdx)) ? palette_.cardHoverBg
                            : palette_.cardBg);
                StrokeRounded(row, 8.0f, palette_.border, 1.0f);

                Color iconColor = dn.isSmallFilesAggregate ? palette_.textMuted : (dn.isFile ? palette_.categoryColors[0] : palette_.moderate);
                D2D1_RECT_F ic = D2D1::RectF(row.left + 12.0f, row.top + 14.0f, row.left + 32.0f, row.top + 34.0f);
                if (dn.isSmallFilesAggregate) {
                    FillRounded(ic, 4.0f, palette_.lockedSoft);
                    DrawTextLine(L"···", ic, fmtBadge_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
                } else if (dn.isFile) {
                    FillRounded(ic, 4.0f, palette_.accentSoft);
                    DrawTextLine(L"F", ic, fmtBadge_, palette_.accent, DWRITE_TEXT_ALIGNMENT_CENTER);
                } else {
                    FillRounded(D2D1::RectF(ic.left, ic.top + 4.0f, ic.right, ic.bottom - 2.0f), 3.0f, iconColor);
                }

                float rightReserve = colActW + colDeltaW + colSizeW + (showBars ? 160.0f : 18.0f);
                float nameMaxR = std::max(row.left + 140.0f, row.right - rightReserve);
                DrawTextLine(dn.name, D2D1::RectF(row.left + 42.0f, row.top + 6.0f, nameMaxR, row.top + 26.0f), fmtBodyBold_, palette_.textPrimary);

                std::wstring sub = dn.isFile
                                       ? sysclean::i18n::Text(L"大文件节点")
                                       : (FormatCount(dn.newFiles) + sysclean::i18n::Text(L" 文件") +
                                          (diffTree_.hasBaseline && dn.deltaFiles != 0
                                               ? (L" (" + std::wstring(dn.deltaFiles > 0 ? L"+" : L"") + std::to_wstring(dn.deltaFiles) + L")")
                                               : L""));
                if (dn.status == DiffStatus::Added) sub = sysclean::i18n::Text(L"[新增] ") + sub;
                else if (dn.status == DiffStatus::Removed) sub = sysclean::i18n::Text(L"[已删除] ") + sub;
                DrawTextLine(sub, D2D1::RectF(row.left + 42.0f, row.top + 26.0f, nameMaxR, row.top + 44.0f),
                             fmtCaption_, dn.status == DiffStatus::Added ? palette_.deep : (dn.status == DiffStatus::Removed ? palette_.safe : palette_.textMuted));

                if (showBars) {
                    float barRight = row.right - colActW - colDeltaW - colSizeW - 14.0f;
                    float barLeft = barRight - 134.0f;
                    if (barLeft > row.left + 170.0f) {
                        D2D1_RECT_F szTrack = D2D1::RectF(barLeft, row.top + 15.0f, barRight, row.top + 21.0f);
                        FillRounded(szTrack, 3.0f, palette_.trackBg);
                        float szPct = std::clamp(static_cast<float>(dn.newBytes) / static_cast<float>(parentNewTotal), 0.0f, 1.0f);
                        if (szPct > 0.0f)
                            FillRounded(D2D1::RectF(szTrack.left, szTrack.top, szTrack.left + std::max(3.0f, 134.0f * szPct), szTrack.bottom), 3.0f, palette_.accent);
                        if (diffTree_.hasBaseline && dn.deltaBytes != 0) {
                            D2D1_RECT_F dlTrack = D2D1::RectF(barLeft, row.top + 27.0f, barRight, row.top + 33.0f);
                            FillRounded(dlTrack, 3.0f, palette_.trackBg);
                            int64_t absDelta = dn.deltaBytes < 0 ? -dn.deltaBytes : dn.deltaBytes;
                            float dPct = std::clamp(static_cast<float>(absDelta) / static_cast<float>(maxAbsDelta), 0.0f, 1.0f);
                            FillRounded(D2D1::RectF(dlTrack.left, dlTrack.top, dlTrack.left + std::max(3.0f, 134.0f * dPct), dlTrack.bottom), 3.0f, dn.deltaBytes > 0 ? palette_.deep : palette_.safe);
                        }
                    }
                }

                std::wstring sizeText = (diffTree_.hasBaseline && viewW >= 620.0f)
                                            ? (FormatBytes(dn.oldBytes) + L" → " + FormatBytes(dn.newBytes))
                                            : FormatBytes(dn.newBytes);
                DrawTextLine(sizeText, D2D1::RectF(row.right - colActW - colDeltaW - colSizeW - 4.0f, row.top + 6.0f,
                                                   row.right - colActW - colDeltaW - 4.0f, row.top + 42.0f),
                             fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);

                Color dTextCol = dn.deltaBytes > 0 ? palette_.deep : (dn.deltaBytes < 0 ? palette_.safe : palette_.textMuted);
                DrawTextLine(diffTree_.hasBaseline ? FormatSignedBytes(dn.deltaBytes) : L"—",
                             D2D1::RectF(row.right - colActW - colDeltaW - 2.0f, row.top + 6.0f, row.right - colActW - 6.0f, row.top + 42.0f),
                             fmtRightBody_, dTextCol, DWRITE_TEXT_ALIGNMENT_TRAILING);

                if (oIdx >= 0) {
                    DrawTextLine(L"↗", openBtn, fmtCenterBtn_, (hoveredHit_ == oIdx) ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
                }
            }
            y += 54.0f;
        }

        if (children.empty()) {
            DrawTextLine(sysclean::i18n::Text(L"该目录下无子目录或 >=8MB 大文件"),
                         D2D1::RectF(view.left + 20.0f, view.top + 120.0f, view.right - 20.0f, view.top + 160.0f),
                         fmtTitle_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
        }

        spaceContentHeight_ = (y + spaceScrollOffset_) - startY;
    }

    // Slim scrollbar thumb
    float viewH = view.bottom - view.top;
    if (spaceContentHeight_ > viewH) {
        float ratio = viewH / spaceContentHeight_;
        float thumbH = std::max(32.0f, viewH * ratio);
        float maxScroll = spaceContentHeight_ - viewH + 28.0f;
        float posRatio = maxScroll > 0.0f ? (spaceScrollOffset_ / maxScroll) : 0.0f;
        float ty = view.top + (viewH - thumbH) * std::clamp(posRatio, 0.0f, 1.0f);
        FillRounded(D2D1::RectF(w - 10.0f, ty + 2.0f, w - 4.0f, ty + thumbH - 2.0f), 3.0f, palette_.scrollThumb);
    }

    rt_->PopAxisAlignedClip();
}

#include "ui/space/space_dup_view.inc"

} // namespace sysclean::ui
