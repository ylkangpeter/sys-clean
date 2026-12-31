    // =========================================================================
    // MODE 2: INLINE ABNORMAL GROWTH (Section 04)
    // =========================================================================
    else if (spaceViewMode_ == 2) {
        if (!diffTree_.hasBaseline) {
            D2D1_RECT_F card = D2D1::RectF(left + padX, y, left + padX + viewW, y + 168.0f);
            FillRounded(card, 8.0f, palette_.cardBg);
            StrokeRounded(card, 8.0f, palette_.border, 1.0f);
            float cx = (card.left + card.right) * 0.5f;
            DrawTextLine(sysclean::i18n::Text(L"仅一次快照，请建立基线"),
                         D2D1::RectF(card.left + 20.0f, card.top + 32.0f, card.right - 20.0f, card.top + 60.0f),
                         fmtTitle_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_CENTER);
            DrawTextLine(sysclean::i18n::Text(L"当前仅有一份快照，请再创建一份以建立对比基线。"),
                         D2D1::RectF(card.left + 20.0f, card.top + 64.0f, card.right - 20.0f, card.top + 88.0f),
                         fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_CENTER);
            std::wstring bLbl = sysclean::i18n::Text(L"创建基线快照");
            float bw = std::clamp(space_ui::MeasureTextW(dwriteFactory_, fmtCenterBtn_, bLbl, 260.0f) + 32.0f, 150.0f, 240.0f);
            D2D1_RECT_F btn = D2D1::RectF(cx - bw * 0.5f, card.top + 104.0f, cx + bw * 0.5f, card.top + 142.0f);
            int bi = PushClippedHit(btn, view, HitKind::SpaceStartSnapshot, -1, -1);
            DrawButton(btn, bLbl.c_str(), true, false, bi >= 0 && hoveredHit_ == bi, fmtCenterBtn_);
            spaceContentHeight_ = 180.0f;
            rt_->PopAxisAlignedClip();
            return;
        }

        // Compute/cache growth report
        GrowthThresholds thr = space_ui::MakeThresholds(spaceGrowthAppliedAbsMiB_, spaceGrowthAppliedRelMiB_,
                                                        spaceGrowthAppliedRelPct_, spaceGrowthAppliedAdded_);
        std::wstring gKey = baseSnap_.filePath + L"|" + currentSnap_.filePath + L"|" +
                            std::to_wstring(diffTree_.oldTimestampUnix) + L"|" + std::to_wstring(diffTree_.newTimestampUnix) + L"|" +
                            std::to_wstring(spaceGrowthAppliedAbsMiB_) + L"|" + std::to_wstring(spaceGrowthAppliedRelMiB_) + L"|" +
                            std::to_wstring(static_cast<int>(spaceGrowthAppliedRelPct_)) + L"|" +
                            (spaceGrowthAppliedAdded_ ? L"1" : L"0") + L"|" + std::to_wstring(diffTree_.nodes.size());
        if (cache.growthKey != gKey) {
            if (!baseSnap_.nodes.empty() && !currentSnap_.nodes.empty()) {
                cache.growth = AnalyzeGrowth(baseSnap_, currentSnap_, thr);
            } else {
                cache.growth = space_ui::BuildGrowthFromDiffFallback(diffTree_, thr);
            }
            cache.growthKey = gKey;
        }
        const auto& gr = cache.growth;

        // 1. Net change summary card
        D2D1_RECT_F sumCard = D2D1::RectF(left + padX, y, left + padX + viewW, y + 76.0f);
        if (sumCard.bottom >= view.top && sumCard.top <= view.bottom) {
            FillRounded(sumCard, 8.0f, palette_.cardBg);
            StrokeRounded(sumCard, 8.0f, palette_.border, 1.0f);
            Color netCol = gr.totalDeltaBytes > 0 ? palette_.deep : (gr.totalDeltaBytes < 0 ? palette_.safe : palette_.textPrimary);
            std::wstring netStr = std::wstring(sysclean::i18n::Text(L"净变: ")) +
                                  (gr.totalDeltaBytes > 0 ? L"▲ " : (gr.totalDeltaBytes < 0 ? L"▼ " : L"")) +
                                  FormatSignedBytes(gr.totalDeltaBytes);
            DrawTextLine(netStr, D2D1::RectF(sumCard.left + 14.0f, sumCard.top + 8.0f, sumCard.left + 260.0f, sumCard.top + 38.0f), fmtTitle_, netCol);

            std::wstring sizes = std::wstring(sysclean::i18n::Text(L"原大小")) + L": " + FormatBytes(gr.oldTotalBytes) +
                                 L"  →  " + sysclean::i18n::Text(L"当前大小") + L": " + FormatBytes(gr.newTotalBytes);
            DrawTextLine(sizes, D2D1::RectF(sumCard.left + 260.0f, sumCard.top + 10.0f, sumCard.right - 14.0f, sumCard.top + 36.0f),
                         fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);

            std::wstring thrSummary = space_ui::FormatThresholdSummary(spaceGrowthAppliedAbsMiB_, spaceGrowthAppliedRelMiB_,
                                                                       spaceGrowthAppliedRelPct_, spaceGrowthAppliedAdded_);
            DrawTextLine(thrSummary, D2D1::RectF(sumCard.left + 14.0f, sumCard.top + 44.0f, sumCard.right - 14.0f, sumCard.top + 68.0f),
                         fmtCaption_, palette_.textMuted);
        }
        y += 86.0f;

        // 2. Collapsible Advanced Thresholds panel
        if (spaceGrowthThrOpen_) {
            const std::wstring pLbl0 = std::wstring(sysclean::i18n::Text(L"绝对(MiB)")) + L": " + std::to_wstring(spaceGrowthThrAbsMiB_);
            const std::wstring pLbl1 = std::wstring(sysclean::i18n::Text(L"相对最小(MiB)")) + L": " + std::to_wstring(spaceGrowthThrRelMiB_);
            wchar_t pb[32] = {};
            swprintf(pb, 32, L"%.0f%%", spaceGrowthThrRelPct_);
            const std::wstring pLbl2 = std::wstring(sysclean::i18n::Text(L"相对(%)")) + L": " + pb;
            const std::wstring addLbl = sysclean::i18n::Text(L"新增按相对阈值");
            const float bw0 = measureBtn(pLbl0, 112.0f, 200.0f);
            const float bw1 = measureBtn(pLbl1, 112.0f, 200.0f);
            const float bw2 = measureBtn(pLbl2, 112.0f, 200.0f);
            const float addW = measureBtn(addLbl, 128.0f, 210.0f) + 18.0f;

            // Precompute wrapped row count so thrH never overlaps Apply/Reset.
            const float innerAvail = std::max(120.0f, viewW - 24.0f);
            float simX = 0.0f;
            int rows = 1;
            for (float itemW : {bw0, bw1, bw2, addW}) {
                if (simX > 0.0f && simX + itemW > innerAvail) { simX = 0.0f; ++rows; }
                simX += itemW + 8.0f;
            }
            const float thrH = 10.0f + static_cast<float>(rows) * 34.0f + 40.0f;

            D2D1_RECT_F tCard = D2D1::RectF(left + padX, y, left + padX + viewW, y + thrH);
            if (tCard.bottom >= view.top && tCard.top <= view.bottom) {
                FillRounded(tCard, 8.0f, palette_.headerBg);
                StrokeRounded(tCard, 8.0f, palette_.borderStrong, 1.0f);
                float tx = tCard.left + 12.0f;
                float ty = tCard.top + 10.0f;
                auto addPreset = [&](const std::wstring& lbl, float bw, int field) {
                    if (tx > tCard.left + 12.0f && tx + bw > tCard.right - 12.0f) { tx = tCard.left + 12.0f; ty += 34.0f; }
                    D2D1_RECT_F r = D2D1::RectF(tx, ty, tx + bw, ty + 28.0f);
                    int hi = PushClippedHit(r, view, HitKind::SpaceGrowthThrPreset, field, -1);
                    DrawButton(r, lbl.c_str(), false, false, hi >= 0 && hoveredHit_ == hi, fmtBadge_);
                    tx += bw + 8.0f;
                };
                addPreset(pLbl0, bw0, 0);
                addPreset(pLbl1, bw1, 1);
                addPreset(pLbl2, bw2, 2);

                if (tx > tCard.left + 12.0f && tx + addW > tCard.right - 12.0f) { tx = tCard.left + 12.0f; ty += 34.0f; }
                D2D1_RECT_F addR = D2D1::RectF(tx, ty, tx + addW, ty + 28.0f);
                int ai = PushClippedHit(addR, view, HitKind::SpaceGrowthThrToggleAdded, -1, -1);
                DrawCheckbox(D2D1::RectF(addR.left + 4.0f, addR.top + 5.0f, addR.left + 22.0f, addR.top + 23.0f),
                             spaceGrowthThrAdded_ ? 2 : 0, false, ai >= 0 && hoveredHit_ == ai);
                DrawTextLine(addLbl, D2D1::RectF(addR.left + 28.0f, addR.top, addR.right, addR.bottom), fmtCaption_, palette_.textPrimary);

                // Apply & Reset on bottom right
                const std::wstring appLbl = sysclean::i18n::Text(L"应用阈值");
                const std::wstring rstLbl = sysclean::i18n::Text(L"恢复默认");
                float rstW = measureBtn(rstLbl, 80.0f, 140.0f);
                float appW = measureBtn(appLbl, 84.0f, 140.0f);
                D2D1_RECT_F appR = D2D1::RectF(tCard.right - 12.0f - appW, tCard.bottom - 36.0f, tCard.right - 12.0f, tCard.bottom - 8.0f);
                D2D1_RECT_F rstR = D2D1::RectF(appR.left - 8.0f - rstW, tCard.bottom - 36.0f, appR.left - 8.0f, tCard.bottom - 8.0f);
                int ri = PushClippedHit(rstR, view, HitKind::SpaceGrowthThrReset, -1, -1);
                int api = PushClippedHit(appR, view, HitKind::SpaceGrowthThrApply, -1, -1);
                DrawButton(rstR, rstLbl.c_str(), false, false, ri >= 0 && hoveredHit_ == ri, fmtBadge_);
                DrawButton(appR, appLbl.c_str(), true, false, api >= 0 && hoveredHit_ == api, fmtBadge_);

                bool dirty = (spaceGrowthThrAbsMiB_ != spaceGrowthAppliedAbsMiB_ ||
                              spaceGrowthThrRelMiB_ != spaceGrowthAppliedRelMiB_ ||
                              std::fabs(spaceGrowthThrRelPct_ - spaceGrowthAppliedRelPct_) > 0.01 ||
                              spaceGrowthThrAdded_ != spaceGrowthAppliedAdded_);
                DrawTextLine(sysclean::i18n::Text(dirty ? L"阈值已更新，点击「应用阈值」生效。" : L"点击来源筛选明细；新增/移除不强算百分比。"),
                             D2D1::RectF(tCard.left + 12.0f, tCard.bottom - 34.0f, rstR.left - 10.0f, tCard.bottom - 8.0f),
                             fmtCaption_, dirty ? palette_.moderate : palette_.textMuted);
            }
            y += thrH + 10.0f;
        }

        // 3. Trend chart (actual date spacing, no forecast for 2 points)
        std::wstring tKey = spaceRootPath_ + L"|" + std::to_wstring(snapshots_.size()) + L"|" +
                            (snapshots_.empty() ? L"" : (std::to_wstring(snapshots_.front().timestampUnix) + L"|" +
                                                         std::to_wstring(snapshots_.back().timestampUnix)));
        if (cache.trendKey != tKey) {
            cache.trend = BuildTrendFromMetadata(snapshots_, spaceRootPath_);
            cache.trendKey = tKey;
        }
        const auto& tr = cache.trend;
        const bool wideTrend = (viewW >= 920.0f);
        const float chartW = wideTrend ? std::floor(viewW * 0.50f) : viewW;
        const float attrW = wideTrend ? (viewW - chartW - 12.0f) : viewW;
        const float attrX = wideTrend ? (left + padX + chartW + 12.0f) : (left + padX);
        const float upperH = 176.0f;

        // Trend Card
        D2D1_RECT_F cCard = D2D1::RectF(left + padX, y, left + padX + chartW, y + upperH);
        if (cCard.bottom >= view.top && cCard.top <= view.bottom) {
            FillRounded(cCard, 8.0f, palette_.cardBg);
            StrokeRounded(cCard, 8.0f, palette_.border, 1.0f);
            DrawTextLine(sysclean::i18n::Text(L"快照趋势（按实际日期间距）"),
                         D2D1::RectF(cCard.left + 12.0f, cCard.top + 8.0f, cCard.right - 140.0f, cCard.top + 30.0f),
                         fmtBodyBold_, palette_.textPrimary);
            if (tr.points.size() == 2) {
                DrawTextLine(sysclean::i18n::Text(L"两点不作趋势预测"),
                             D2D1::RectF(cCard.left + 12.0f, cCard.top + 8.0f, cCard.right - 12.0f, cCard.top + 30.0f),
                             fmtCaption_, palette_.moderate, DWRITE_TEXT_ALIGNMENT_TRAILING);
            }
            if (tr.points.size() >= 2) {
                const float padL = 62.0f;
                float gx = cCard.left + padL, gright = cCard.right - 18.0f;
                float gy = cCard.top + 42.0f, gbot = cCard.bottom - 30.0f;
                float gw = std::max(40.0f, gright - gx);
                float gh = std::max(30.0f, gbot - gy);

                uint64_t tMin = tr.points.front().timestampUnix;
                uint64_t tMax = tr.points.back().timestampUnix;
                double tSpan = tMax > tMin ? static_cast<double>(tMax - tMin) : 1.0;
                uint64_t bMin = tr.minBytes;
                uint64_t bMax = tr.maxBytes;
                double bSpan = bMax > bMin ? static_cast<double>(bMax - bMin) : std::max<double>(1.0, static_cast<double>(bMax) * 0.1);

                brush_->SetColor(palette_.divider.ToD2D());
                rt_->DrawLine(D2D1::Point2F(gx, gy), D2D1::Point2F(gright, gy), brush_, 0.8f);
                rt_->DrawLine(D2D1::Point2F(gx, gbot), D2D1::Point2F(gright, gbot), brush_, 1.0f);
                DrawTextLine(FormatBytes(bMax), D2D1::RectF(cCard.left + 6.0f, gy - 9.0f, gx - 6.0f, gy + 9.0f),
                             fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
                DrawTextLine(FormatBytes(bMin), D2D1::RectF(cCard.left + 6.0f, gbot - 9.0f, gx - 6.0f, gbot + 9.0f),
                             fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);

                std::vector<D2D1_POINT_2F> pts;
                pts.reserve(tr.points.size());
                for (size_t i = 0; i < tr.points.size(); ++i) {
                    const auto& pt = tr.points[i];
                    float pxRatio = (tMax > tMin) ? static_cast<float>((pt.timestampUnix - tMin) / tSpan)
                                                  : (static_cast<float>(i) / static_cast<float>(std::max<size_t>(1, tr.points.size() - 1)));
                    float pyRatio = static_cast<float>((pt.totalBytes - bMin) / bSpan);
                    pts.push_back(D2D1::Point2F(gx + pxRatio * gw, gbot - std::clamp(pyRatio, 0.0f, 1.0f) * (gh - 8.0f) - 4.0f));
                }
                brush_->SetColor(palette_.accent.ToD2D());
                for (size_t i = 1; i < pts.size(); ++i) {
                    rt_->DrawLine(pts[i - 1], pts[i], brush_, 2.0f);
                }
                float prevRight = -1e9f;
                for (size_t i = 0; i < pts.size(); ++i) {
                    rt_->FillEllipse(D2D1::Ellipse(pts[i], 4.0f, 4.0f), brush_);
                    if (i == 0 || i + 1 == pts.size() || tr.points.size() <= 4) {
                        const std::wstring& lbl = tr.points[i].shortDateText;
                        const float halfW = std::max(26.0f, space_ui::MeasureTextW(dwriteFactory_, fmtCaption_, lbl, 120.0f) * 0.5f + 2.0f);
                        const float lblLeft = std::max(cCard.left + 4.0f, std::min(cCard.right - 4.0f - halfW * 2.0f, pts[i].x - halfW));
                        const float lblRight = std::min(cCard.right - 4.0f, lblLeft + halfW * 2.0f);
                        if (i > 0 && i + 1 < pts.size() && lblLeft < prevRight + 4.0f) continue;
                        if (i + 1 == pts.size() && lblLeft < prevRight + 4.0f) continue;
                        DrawTextLine(lbl,
                                     D2D1::RectF(lblLeft, gbot + 4.0f, lblRight, cCard.bottom - 4.0f),
                                     fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
                        prevRight = lblRight;
                    }
                }
            } else {
                DrawTextLine(sysclean::i18n::Text(L"暂无趋势数据，请先创建快照。"),
                             D2D1::RectF(cCard.left + 12.0f, cCard.top + 60.0f, cCard.right - 12.0f, cCard.top + 90.0f),
                             fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
            }
        }

        // Source Attribution Summary Card
        float attrY = wideTrend ? y : (cCard.bottom + 10.0f);
        D2D1_RECT_F aCard = D2D1::RectF(attrX, attrY, attrX + attrW, attrY + upperH);
        if (aCard.bottom >= view.top && aCard.top <= view.bottom) {
            FillRounded(aCard, 8.0f, palette_.cardBg);
            StrokeRounded(aCard, 8.0f, palette_.border, 1.0f);
            DrawTextLine(sysclean::i18n::Text(L"归因来源汇总"),
                         D2D1::RectF(aCard.left + 12.0f, aCard.top + 8.0f, aCard.right - 12.0f, aCard.top + 30.0f),
                         fmtBodyBold_, palette_.textPrimary);

            float ary = aCard.top + 34.0f;
            const float aNetW = 86.0f, aCntW = 40.0f;
            const bool showGS = (attrW >= 420.0f);
            const float aGrowW = showGS ? 78.0f : 0.0f;
            const float aShrW = showGS ? 78.0f : 0.0f;
            DrawTextLine(sysclean::i18n::Text(L"来源"), D2D1::RectF(aCard.left + 12.0f, ary, aCard.right - aNetW - aGrowW - aShrW - aCntW - 14.0f, ary + 22.0f), fmtCaption_, palette_.textMuted);
            DrawTextLine(sysclean::i18n::Text(L"净变化"), D2D1::RectF(aCard.right - aNetW - aGrowW - aShrW - aCntW - 10.0f, ary, aCard.right - aGrowW - aShrW - aCntW - 10.0f, ary + 22.0f), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
            if (showGS) {
                DrawTextLine(sysclean::i18n::Text(L"增长"), D2D1::RectF(aCard.right - aGrowW - aShrW - aCntW - 8.0f, ary, aCard.right - aShrW - aCntW - 8.0f, ary + 22.0f), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
                DrawTextLine(sysclean::i18n::Text(L"缩减"), D2D1::RectF(aCard.right - aShrW - aCntW - 6.0f, ary, aCard.right - aCntW - 6.0f, ary + 22.0f), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
            }
            DrawTextLine(sysclean::i18n::Text(L"项数"), D2D1::RectF(aCard.right - aCntW - 8.0f, ary, aCard.right - 10.0f, ary + 22.0f), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
            ary += 24.0f;

            for (size_t i = 0; i < gr.attributionTotals.size() && ary + 26.0f <= aCard.bottom - 4.0f; ++i) {
                const auto& as = gr.attributionTotals[i];
                D2D1_RECT_F rr = D2D1::RectF(aCard.left + 6.0f, ary, aCard.right - 6.0f, ary + 25.0f);
                int si = PushClippedHit(rr, view, HitKind::SpaceGrowthSourceSelect, static_cast<int>(as.source), -1);
                bool active = (spaceGrowthSource_ == static_cast<int>(as.source));
                if (active || (si >= 0 && hoveredHit_ == si)) {
                    FillRounded(rr, 4.0f, active ? palette_.cardActiveBg : palette_.cardHoverBg);
                }
                std::wstring lbl = as.label.empty() ? std::wstring(sysclean::i18n::Display(AttributionSourceLabel(as.source))) : as.label;
                DrawTextLine(lbl, D2D1::RectF(rr.left + 6.0f, rr.top, rr.right - aNetW - aGrowW - aShrW - aCntW - 10.0f, rr.bottom), fmtCaption_, active ? palette_.accent : palette_.textPrimary);
                Color nc = as.netDeltaBytes > 0 ? palette_.deep : (as.netDeltaBytes < 0 ? palette_.safe : palette_.textMuted);
                DrawTextLine(FormatSignedBytes(as.netDeltaBytes), D2D1::RectF(rr.right - aNetW - aGrowW - aShrW - aCntW - 6.0f, rr.top, rr.right - aGrowW - aShrW - aCntW - 6.0f, rr.bottom), fmtCaption_, nc, DWRITE_TEXT_ALIGNMENT_TRAILING);
                if (showGS) {
                    DrawTextLine(as.growthBytes > 0 ? (L"+" + FormatBytes(as.growthBytes)) : L"—",
                                 D2D1::RectF(rr.right - aGrowW - aShrW - aCntW - 4.0f, rr.top, rr.right - aShrW - aCntW - 4.0f, rr.bottom), fmtCaption_, palette_.deep, DWRITE_TEXT_ALIGNMENT_TRAILING);
                    DrawTextLine(as.shrinkBytes > 0 ? (L"−" + FormatBytes(as.shrinkBytes)) : L"—",
                                 D2D1::RectF(rr.right - aShrW - aCntW - 2.0f, rr.top, rr.right - aCntW - 2.0f, rr.bottom), fmtCaption_, palette_.safe, DWRITE_TEXT_ALIGNMENT_TRAILING);
                }
                DrawTextLine(std::to_wstring(as.hotspotCount), D2D1::RectF(rr.right - aCntW - 2.0f, rr.top, rr.right - 4.0f, rr.bottom), fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                ary += 27.0f;
            }
            if (gr.attributionTotals.empty()) {
                DrawTextLine(sysclean::i18n::Text(L"没有符合当前筛选和阈值的异常项。"),
                             D2D1::RectF(aCard.left + 12.0f, ary + 18.0f, aCard.right - 12.0f, ary + 46.0f),
                             fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
            }
        }

        y = (wideTrend ? cCard.bottom : aCard.bottom) + 12.0f;

        // 4. Filtered Hotspot Detail Table (cached in spaceCache_)
        std::wstring fKey = gKey + L"|" + std::to_wstring(spaceGrowthSource_) + L"|" + std::to_wstring(spaceGrowthFilter_);
        if (cache.filteredHotspotsKey != fKey) {
            cache.filteredHotspots.clear();
            auto matchFilter = [&](const GrowthHotspot& gh) {
                if (spaceGrowthSource_ >= 0 && static_cast<int>(gh.attribution.source) != spaceGrowthSource_) return false;
                if (spaceGrowthFilter_ == 1) return gh.deltaBytes > 0;
                if (spaceGrowthFilter_ == 2) return gh.deltaBytes < 0;
                if (spaceGrowthFilter_ == 3) return gh.isNew || gh.status == DiffStatus::Added || gh.status == DiffStatus::Removed;
                return true;
            };
            for (const auto& gh : gr.growthHotspots) if (matchFilter(gh)) cache.filteredHotspots.push_back(gh);
            for (const auto& gh : gr.shrinkHotspots) if (matchFilter(gh)) cache.filteredHotspots.push_back(gh);
            cache.filteredHotspotsKey = std::move(fKey);
        }

        DrawTextLine(sysclean::i18n::Text(L"增长热点明细"),
                     D2D1::RectF(left + padX, y, left + padX + viewW, y + 24.0f), fmtBodyBold_, palette_.textPrimary);
        y += 28.0f;

        const bool showOldPct = (viewW >= 820.0f);
        const float cStW = 68.0f, cSrcW = (viewW >= 720.0f) ? 110.0f : 0.0f;
        const float cCurW = 86.0f, cChgW = 94.0f;
        const float cOldW = showOldPct ? 84.0f : 0.0f;
        const float cPctW = showOldPct ? 66.0f : 0.0f;
        const float cActW = 30.0f;

        D2D1_RECT_F th = D2D1::RectF(left + padX, y, left + padX + viewW, y + 30.0f);
        if (th.bottom >= view.top && th.top <= view.bottom) {
            FillRounded(th, 6.0f, palette_.headerBg);
            float x = th.left + 8.0f;
            DrawTextLine(sysclean::i18n::Text(L"状态"), D2D1::RectF(x, th.top, x + cStW, th.bottom), fmtCaption_, palette_.textMuted);
            x += cStW + 4.0f;
            if (cSrcW > 0.0f) {
                DrawTextLine(sysclean::i18n::Text(L"来源"), D2D1::RectF(x, th.top, x + cSrcW, th.bottom), fmtCaption_, palette_.textMuted);
                x += cSrcW + 4.0f;
            }
            float rx = th.right - cActW - 6.0f;
            DrawTextLine(sysclean::i18n::Text(L"变化"), D2D1::RectF(rx - cChgW, th.top, rx, th.bottom), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
            rx -= cChgW + 8.0f;
            DrawTextLine(sysclean::i18n::Text(L"当前大小"), D2D1::RectF(rx - cCurW, th.top, rx, th.bottom), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
            rx -= cCurW + 8.0f;
            if (showOldPct) {
                DrawTextLine(sysclean::i18n::Text(L"原大小"), D2D1::RectF(rx - cOldW, th.top, rx, th.bottom), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
                rx -= cOldW + 8.0f;
                DrawTextLine(sysclean::i18n::Text(L"幅度"), D2D1::RectF(rx - cPctW, th.top, rx, th.bottom), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
                rx -= cPctW + 8.0f;
            }
            DrawTextLine(sysclean::i18n::Text(L"路径"), D2D1::RectF(x, th.top, rx, th.bottom), fmtCaption_, palette_.textMuted);
        }
        y += 34.0f;

        for (size_t i = 0; i < cache.filteredHotspots.size(); ++i) {
            const auto& gh = cache.filteredHotspots[i];
            D2D1_RECT_F rr = D2D1::RectF(left + padX, y, left + padX + viewW, y + 38.0f);
            if (rr.bottom >= view.top - 12.0f && rr.top <= view.bottom + 12.0f) {
                int ri = PushClippedHit(rr, view, HitKind::SpaceGrowthRowSelect, static_cast<int>(i), -1);
                bool sel = (spaceGrowthSelectedIdx_ == static_cast<int>(i));
                FillRounded(rr, 6.0f, sel ? palette_.cardActiveBg : (ri >= 0 && hoveredHit_ == ri ? palette_.cardHoverBg : palette_.cardBg));
                StrokeRounded(rr, 6.0f, palette_.border, 0.8f);

                float x = rr.left + 8.0f;
                Color sc = space_ui::DiffStatusColor(gh.status, palette_);
                DrawTextLine(std::wstring(space_ui::DiffStatusSym(gh.status)) + L" " + space_ui::DiffStatusText(gh.status),
                             D2D1::RectF(x, rr.top, x + cStW, rr.bottom), fmtCaption_, sc);
                x += cStW + 4.0f;
                if (cSrcW > 0.0f) {
                    std::wstring src = gh.attribution.source == AttributionSource::PathOnly
                                           ? std::wstring(sysclean::i18n::Display(AttributionSourceLabel(gh.attribution.source)))
                                           : gh.attribution.label;
                    DrawTextLine(src, D2D1::RectF(x, rr.top, x + cSrcW, rr.bottom), fmtCaption_, palette_.textSecondary);
                    x += cSrcW + 4.0f;
                }
                float rx = rr.right - cActW - 6.0f;
                DrawTextLine(FormatSignedBytes(gh.deltaBytes), D2D1::RectF(rx - cChgW, rr.top, rx, rr.bottom), fmtRightBody_, sc, DWRITE_TEXT_ALIGNMENT_TRAILING);
                rx -= cChgW + 8.0f;
                DrawTextLine(FormatBytes(gh.newBytes), D2D1::RectF(rx - cCurW, rr.top, rx, rr.bottom), fmtCaption_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                rx -= cCurW + 8.0f;
                if (showOldPct) {
                    DrawTextLine(FormatBytes(gh.oldBytes), D2D1::RectF(rx - cOldW, rr.top, rx, rr.bottom), fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                    rx -= cOldW + 8.0f;
                    DrawTextLine(space_ui::FormatGrowthPctSafe(gh.growthPercent, gh.isNew, gh.status),
                                 D2D1::RectF(rx - cPctW, rr.top, rx, rr.bottom), fmtCaption_,
                                 (gh.isNew || gh.status == DiffStatus::Added) ? palette_.moderate : palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                    rx -= cPctW + 8.0f;
                }
                DrawTextLine(gh.fullPath.empty() ? gh.relativePath : gh.fullPath, D2D1::RectF(x, rr.top, rx, rr.bottom), fmtMono_, palette_.textPrimary);

                if (!gh.isSmallFilesAggregate && space_ui::IsPotentialLocalPath(gh.fullPath)) {
                    D2D1_RECT_F op = D2D1::RectF(rr.right - 30.0f, rr.top + 7.0f, rr.right - 6.0f, rr.bottom - 7.0f);
                    int oi = PushClippedHit(op, view, HitKind::SpaceOpenExplorer, static_cast<int>(gh.diffNodeIdx), -1);
                    DrawTextLine(L"↗", op, fmtCenterBtn_, oi >= 0 && hoveredHit_ == oi ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
                }
            }
            y += 42.0f;
        }
        if (cache.filteredHotspots.empty()) {
            DrawTextLine(sysclean::i18n::Text(L"没有符合当前筛选和阈值的异常项。"),
                         D2D1::RectF(left + padX, y + 20.0f, left + padX + viewW, y + 52.0f),
                         fmtBody_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
            y += 64.0f;
        }

        spaceContentHeight_ = (y + spaceScrollOffset_) - startY + 12.0f;
    }
