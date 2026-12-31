    // =========================================================================
    // MODE 1: INLINE TREEMAP (Section 04)
    // =========================================================================
    if (spaceViewMode_ == 1) {
        const bool wideSplit = (w >= 1080.0f);
        const float gap = 14.0f;
        float mapW = wideSplit ? std::floor((viewW - gap) * (static_cast<float>(spaceSplitPct_) / 100.0f)) : viewW;
        if (wideSplit) {
            float minRight = 360.0f;
            if (viewW - gap - mapW < minRight) mapW = std::max(320.0f, viewW - gap - minRight);
        }
        const float mapX = left + padX;
        const float detailX = wideSplit ? (mapX + mapW + gap) : mapX;
        const float detailW = wideSplit ? (viewW - mapW - gap) : viewW;

        const float mapHeaderH = 38.0f;
        const float infoBarH = 54.0f;
        const float mapCanvasH = wideSplit
                                     ? std::max(280.0f, (view.bottom - startY) - mapHeaderH - infoBarH - 18.0f)
                                     : std::clamp((view.bottom - startY) * 0.52f, 220.0f, 360.0f);

        // Header strip above treemap
        D2D1_RECT_F mHdr = D2D1::RectF(mapX, y, mapX + mapW, y + mapHeaderH);
        FillRounded(mHdr, 8.0f, palette_.cardBg);
        StrokeRounded(mHdr, 8.0f, palette_.border, 1.0f);
        const auto& curNode = diffTree_.nodes[currentDiffNode_];
        std::wstring mTitle = (diffTree_.newTimestampUnix > 0 ? FormatUnixTimestampShort(diffTree_.newTimestampUnix) + L" · " : L"") +
                              FormatBytes(curNode.newBytes);
        DrawTextLine(mTitle, D2D1::RectF(mHdr.left + 12.0f, mHdr.top, mHdr.left + 210.0f, mHdr.bottom), fmtBodyBold_, palette_.textPrimary);

        // Legend (right side of treemap header)
        float lx = mHdr.right - 10.0f;
        auto drawLegend = [&](const wchar_t* label, const Color& col) {
            float tw = space_ui::MeasureTextW(dwriteFactory_, fmtCaption_, label, 120.0f);
            float itemW = tw + 16.0f;
            if (lx - itemW < mHdr.left + 200.0f) return;
            DrawTextLine(label, D2D1::RectF(lx - tw, mHdr.top, lx, mHdr.bottom), fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
            FillRounded(D2D1::RectF(lx - tw - 12.0f, mHdr.top + 14.0f, lx - tw - 4.0f, mHdr.top + 22.0f), 2.0f, col);
            lx -= itemW + 8.0f;
        };
        if (spaceTreemapDiff_ && diffTree_.hasBaseline) {
            drawLegend(sysclean::i18n::Text(L"缩减"), palette_.safe);
            drawLegend(sysclean::i18n::Text(L"新增"), palette_.moderate);
            drawLegend(sysclean::i18n::Text(L"增长"), palette_.deep);
        } else {
            drawLegend(sysclean::i18n::Text(L"小文件聚合"), Hex(palette_.isDark ? 0x455166 : 0x64748B));
            drawLegend(sysclean::i18n::Text(L"目录"), Hex(palette_.isDark ? 0x2B5B9E : 0x3B82F6));
        }

        // Compute / cache squarified treemap
        D2D1_RECT_F canvasRect = D2D1::RectF(mapX, mHdr.bottom + 6.0f, mapX + mapW, mHdr.bottom + 6.0f + mapCanvasH);
        FillRounded(canvasRect, 8.0f, palette_.headerBg);
        StrokeRounded(canvasRect, 8.0f, palette_.border, 1.0f);

        std::wstring mapKey = diffTree_.rootPath + L"|" + std::to_wstring(diffTree_.oldTimestampUnix) + L"|" +
                              std::to_wstring(diffTree_.newTimestampUnix) + L"|" + std::to_wstring(diffTree_.nodes.size()) + L"|" +
                              std::to_wstring(currentDiffNode_) + L"|" + std::to_wstring(static_cast<int>(mapW)) + L"|" +
                              std::to_wstring(static_cast<int>(mapCanvasH)) + L"|" + (spaceTreemapDiff_ ? L"1" : L"0");
        if (cache.mapKey != mapKey) {
            TreemapOptions opts;
            opts.width = std::max(40.0f, mapW - 8.0f);
            opts.height = std::max(40.0f, mapCanvasH - 8.0f);
            opts.maxRectangles = 48;
            opts.minRectAreaPx = 140.0f;
            cache.treemap = BuildTreemapLayout(diffTree_, currentDiffNode_, opts);
            cache.mapKey = mapKey;
        }

        int hoveredMapIdx = -1;
        for (size_t i = 0; i < cache.treemap.items.size(); ++i) {
            const auto& it = cache.treemap.items[i];
            if (!it.rect.IsValid()) continue;
            D2D1_RECT_F r = D2D1::RectF(canvasRect.left + 4.0f + it.rect.x + 1.0f,
                                        canvasRect.top + 4.0f + it.rect.y + 1.0f,
                                        canvasRect.left + 4.0f + it.rect.x + it.rect.w - 1.0f,
                                        canvasRect.top + 4.0f + it.rect.y + it.rect.h - 1.0f);
            if (r.right <= r.left + 1.0f || r.bottom <= r.top + 1.0f) continue;

            int hi = PushClippedHit(r, view, HitKind::SpaceTreemapItem, static_cast<int>(i), -1);
            const bool isHov = (hi >= 0 && hoveredHit_ == hi);
            const bool isSel = (spaceSelectedMapIdx_ == static_cast<int>(i));
            if (isHov) hoveredMapIdx = static_cast<int>(i);

            Color fill = space_ui::TreemapFill(it, spaceTreemapDiff_ && diffTree_.hasBaseline, palette_.isDark);
            FillRounded(r, 3.0f, fill);
            if (isSel || isHov) {
                StrokeRounded(r, 3.0f, isSel ? palette_.accent : palette_.textPrimary, isSel ? 2.2f : 1.4f);
            } else {
                StrokeRounded(r, 3.0f, palette_.windowBg, 0.8f);
            }

            float rw = r.right - r.left;
            float rh = r.bottom - r.top;
            if (rw >= 62.0f && rh >= 24.0f) {
                const bool lightBg = space_ui::IsLightFill(fill);
                Color fg = lightBg ? Hex(0x0F172A) : Hex(0xF8FAFC);
                Color metaFg = lightBg ? Hex(0x1E293B, 0.90f) : Hex(0xE2E8F0, 0.90f);
                std::wstring lbl = it.label;
                if (spaceTreemapDiff_ && diffTree_.hasBaseline) {
                    lbl = std::wstring(space_ui::DiffStatusSym(it.diffStatus)) + L" " + lbl;
                }
                DrawTextLine(lbl, D2D1::RectF(r.left + 6.0f, r.top + 4.0f, r.right - 6.0f, r.top + 22.0f), fmtCaption_, fg);
                if (rh >= 42.0f) {
                    std::wstring meta = FormatBytes(it.bytes) + L" · " + space_ui::FormatPercent1(it.shareRatio);
                    DrawTextLine(meta, D2D1::RectF(r.left + 6.0f, r.top + 22.0f, r.right - 6.0f, r.top + 40.0f), fmtCaption_, metaFg);
                }
            }
        }
        if (cache.treemap.items.empty()) {
            DrawTextLine(sysclean::i18n::Text(L"无子项可显示"), canvasRect, fmtBody_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
        }

        // Hover / Selected info bar below treemap (shows exact bytes & path even for tiny blocks)
        D2D1_RECT_F infoRect = D2D1::RectF(mapX, canvasRect.bottom + 6.0f, mapX + mapW, canvasRect.bottom + 6.0f + infoBarH);
        FillRounded(infoRect, 8.0f, palette_.cardBg);
        StrokeRounded(infoRect, 8.0f, palette_.border, 1.0f);

        int showIdx = (hoveredMapIdx >= 0) ? hoveredMapIdx : spaceSelectedMapIdx_;
        if (showIdx >= 0 && static_cast<size_t>(showIdx) < cache.treemap.items.size()) {
            const auto& it = cache.treemap.items[showIdx];
            std::wstring line1 = it.label + L" · " + FormatBytes(it.bytes) + L" (" + space_ui::FormatPercent1(it.shareRatio) +
                                 L") · " + sysclean::i18n::Text(L"字节精确值: ") + space_ui::FormatExactBytes(it.bytes);
            if (diffTree_.hasBaseline && it.deltaBytes != 0) {
                line1 += L" · " + std::wstring(space_ui::DiffStatusSym(it.diffStatus)) + L" " + FormatSignedBytes(it.deltaBytes);
            }
            const bool copyEnabled = !it.isGrouped && !it.fullPath.empty();
            float copyBtnW = copyEnabled ? measureBtn(sysclean::i18n::Text(L"复制路径"), 76.0f, 120.0f) : 0.0f;
            if (copyEnabled) {
                D2D1_RECT_F cp = D2D1::RectF(infoRect.right - 10.0f - copyBtnW, infoRect.top + 12.0f, infoRect.right - 10.0f, infoRect.bottom - 12.0f);
                int ci = PushClippedHit(cp, view, HitKind::SpaceCopySelectedPath, showIdx, -1);
                DrawButton(cp, sysclean::i18n::Text(L"复制路径"), false, false, ci >= 0 && hoveredHit_ == ci, fmtBadge_);
            }
            float textR = infoRect.right - (copyEnabled ? (copyBtnW + 20.0f) : 12.0f);
            DrawTextLine(line1, D2D1::RectF(infoRect.left + 12.0f, infoRect.top + 6.0f, textR, infoRect.top + 27.0f), fmtBodyBold_, palette_.textPrimary);
            std::wstring line2 = it.isGrouped
                                     ? std::wstring(sysclean::i18n::Text(L"按字节面积计算，极小项自动聚合")) + L" (" + std::to_wstring(it.groupedMemberCount) + L")"
                                     : it.fullPath;
            DrawTextLine(line2, D2D1::RectF(infoRect.left + 12.0f, infoRect.top + 28.0f, textR, infoRect.bottom - 6.0f),
                         it.isGrouped ? fmtCaption_ : fmtMono_, palette_.textSecondary);
        } else {
            DrawTextLine(sysclean::i18n::Text(L"点击图块选中，双击目录可下钻；仅有效路径可打开目录。"),
                         D2D1::RectF(infoRect.left + 12.0f, infoRect.top + 6.0f, infoRect.right - 12.0f, infoRect.top + 27.0f),
                         fmtCaption_, palette_.textSecondary);
            DrawTextLine(sysclean::i18n::Text(L"按字节面积计算，极小项自动聚合"),
                         D2D1::RectF(infoRect.left + 12.0f, infoRect.top + 28.0f, infoRect.right - 12.0f, infoRect.bottom - 6.0f),
                         fmtCaption_, palette_.textMuted);
        }

        // Right (or bottom) detail panel: shared Types / Top 100 tabs
        std::wstring statsKey = currentSnap_.filePath + L"|" + std::to_wstring(currentSnap_.timestampUnix) + L"|" +
                                std::to_wstring(currentSnap_.nodes.size()) + L"|" + std::to_wstring(diffTree_.nodes.size()) +
                                L"|" + std::to_wstring(currentDiffNode_);
        if (cache.statsKey != statsKey) {
            if (!currentSnap_.nodes.empty()) {
                uint32_t snapNode = space_ui::FindSnapNodeForDiff(currentSnap_, diffTree_, currentDiffNode_);
                cache.stats = ComputeSubtreeFileStats(currentSnap_, snapNode, 100);
            } else {
                cache.stats = space_ui::BuildStatsFromDiffFallback(diffTree_, currentDiffNode_);
            }
            cache.statsKey = statsKey;
        }

        float dy = wideSplit ? y : (infoRect.bottom + 14.0f);
        const size_t detailCount = spaceDetailLarge_ ? std::min<size_t>(100, cache.stats.topLargeFiles.size()) : cache.stats.typeStats.size();
        const float neededDetailH = std::max(240.0f, static_cast<float>(detailCount) * 32.0f + 80.0f);
        float panelH = wideSplit ? std::max(infoRect.bottom - y, neededDetailH) : neededDetailH;
        D2D1_RECT_F dCard = D2D1::RectF(detailX, dy, detailX + detailW, dy + panelH);
        FillRounded(dCard, 8.0f, palette_.cardBg);
        StrokeRounded(dCard, 8.0f, palette_.border, 1.0f);

        // Tab bar inside detail panel
        float dtx = dCard.left + 12.0f;
        auto dTab = [&](const wchar_t* text, bool active, int idx) {
            float tw = std::clamp(space_ui::MeasureTextW(dwriteFactory_, fmtBadge_, text, 180.0f) + 20.0f, 80.0f, 160.0f);
            D2D1_RECT_F r = D2D1::RectF(dtx, dCard.top + 6.0f, dtx + tw, dCard.top + 36.0f);
            int hi = PushClippedHit(r, view, HitKind::SpaceDetailTab, idx, -1);
            DrawTab(r, text, active, hi >= 0 && hoveredHit_ == hi);
            dtx += tw + 8.0f;
        };
        dTab(sysclean::i18n::Text(L"类型分布"), !spaceDetailLarge_, 0);
        dTab(sysclean::i18n::Text(L"Top 100"), spaceDetailLarge_, 1);

        brush_->SetColor(palette_.divider.ToD2D());
        rt_->DrawLine(D2D1::Point2F(dCard.left, dCard.top + 38.0f), D2D1::Point2F(dCard.right, dCard.top + 38.0f), brush_, 1.0f);

        // Table header
        float rowY = dCard.top + 40.0f;
        const float colSizeW = 92.0f;
        const float colPctW = 62.0f;
        DrawTextLine(sysclean::i18n::Text(spaceDetailLarge_ ? L"名称" : L"类型"),
                     D2D1::RectF(dCard.left + 12.0f, rowY, dCard.right - colSizeW - colPctW - 18.0f, rowY + 30.0f), fmtCaption_, palette_.textMuted);
        DrawTextLine(sysclean::i18n::Text(L"占比"),
                     D2D1::RectF(dCard.right - colSizeW - colPctW - 12.0f, rowY, dCard.right - colSizeW - 12.0f, rowY + 30.0f),
                     fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
        DrawTextLine(sysclean::i18n::Text(L"大小"),
                     D2D1::RectF(dCard.right - colSizeW - 8.0f, rowY, dCard.right - 12.0f, rowY + 30.0f),
                     fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
        rowY += 32.0f;
        brush_->SetColor(palette_.divider.ToD2D());
        rt_->DrawLine(D2D1::Point2F(dCard.left + 8.0f, rowY), D2D1::Point2F(dCard.right - 8.0f, rowY), brush_, 1.0f);

        if (!spaceDetailLarge_) {
            for (size_t i = 0; i < cache.stats.typeStats.size() && rowY + 32.0f <= dCard.bottom; ++i) {
                const auto& ts = cache.stats.typeStats[i];
                D2D1_RECT_F rr = D2D1::RectF(dCard.left + 6.0f, rowY + 1.0f, dCard.right - 6.0f, rowY + 31.0f);
                if (rr.bottom >= view.top && rr.top <= view.bottom) {
                    Color sw = ts.isUnknownSmallBucket ? Hex(palette_.isDark ? 0x455166 : 0x64748B) : space_ui::VisualCatColor(ts.category, palette_.isDark);
                    FillRounded(D2D1::RectF(rr.left + 6.0f, rr.top + 10.0f, rr.left + 16.0f, rr.top + 20.0f), 2.5f, sw);
                    DrawTextLine(ts.label, D2D1::RectF(rr.left + 22.0f, rr.top, rr.right - colSizeW - colPctW - 14.0f, rr.bottom), fmtCaption_, palette_.textPrimary);
                    DrawTextLine(space_ui::FormatPercent1(ts.shareRatio),
                                 D2D1::RectF(rr.right - colSizeW - colPctW - 10.0f, rr.top, rr.right - colSizeW - 8.0f, rr.bottom),
                                 fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                    DrawTextLine(FormatBytes(ts.bytes),
                                 D2D1::RectF(rr.right - colSizeW - 4.0f, rr.top, rr.right - 6.0f, rr.bottom),
                                 fmtRightBody_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                }
                rowY += 32.0f;
            }
            if (cache.stats.typeStats.empty()) {
                DrawTextLine(sysclean::i18n::Text(L"无子项可显示"), D2D1::RectF(dCard.left + 12.0f, rowY + 20.0f, dCard.right - 12.0f, rowY + 50.0f),
                             fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
            }
        } else {
            for (size_t i = 0; i < cache.stats.topLargeFiles.size() && rowY + 32.0f <= dCard.bottom; ++i) {
                const auto& lf = cache.stats.topLargeFiles[i];
                D2D1_RECT_F rr = D2D1::RectF(dCard.left + 6.0f, rowY + 1.0f, dCard.right - 6.0f, rowY + 31.0f);
                if (rr.bottom >= view.top && rr.top <= view.bottom) {
                    int hi = PushClippedHit(rr, view, HitKind::SpaceSelectTopFile, static_cast<int>(i), -1);
                    const bool isSel = (!cache.selectedPath.empty() && EqualsI(cache.selectedPath, lf.fullPath));
                    if (isSel || (hi >= 0 && hoveredHit_ == hi)) {
                        FillRounded(rr, 4.0f, isSel ? palette_.cardActiveBg : palette_.cardHoverBg);
                    }
                    DrawTextLine(lf.name, D2D1::RectF(rr.left + 8.0f, rr.top, rr.right - colSizeW - colPctW - 14.0f, rr.bottom), fmtCaption_, palette_.textPrimary);
                    DrawTextLine(space_ui::FormatPercent1(lf.shareRatio),
                                 D2D1::RectF(rr.right - colSizeW - colPctW - 10.0f, rr.top, rr.right - colSizeW - 8.0f, rr.bottom),
                                 fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                    DrawTextLine(FormatBytes(lf.bytes),
                                 D2D1::RectF(rr.right - colSizeW - 4.0f, rr.top, rr.right - 6.0f, rr.bottom),
                                 fmtRightBody_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                }
                rowY += 32.0f;
            }
            if (cache.stats.topLargeFiles.empty()) {
                DrawTextLine(sysclean::i18n::Text(L"无子项可显示"), D2D1::RectF(dCard.left + 12.0f, rowY + 20.0f, dCard.right - 12.0f, rowY + 50.0f),
                             fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
            }
        }

        spaceContentHeight_ = std::max(infoRect.bottom, dCard.bottom) + spaceScrollOffset_ - startY + 12.0f;
    }
