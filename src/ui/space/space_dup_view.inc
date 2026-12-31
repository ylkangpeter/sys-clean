void MainWindow::DrawDupInspector(float w, float h) {
    const float padX = DipWidth() < 1000.0f ? 16.0f : 20.0f;
    const float left = 0.0f;
    const float top = kHeaderHeight + 150.0f;
    const float bottom = h - kStatusBarHeight;
    auto measureBtn = [&](const std::wstring& s, float minW = 68.0f, float maxW = 240.0f) {
        return std::clamp(space_ui::MeasureTextW(dwriteFactory_, fmtBadge_, s, 300.0f) + 24.0f, minW, maxW);
    };

    D2D1_RECT_F tb = D2D1::RectF(left, top, w, top + kToolbarHeight);
    brush_->SetColor(palette_.windowBg.ToD2D());
    rt_->FillRectangle(tb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(left, tb.bottom), D2D1::Point2F(w, tb.bottom), brush_, 1.0f);

    const bool dupBusy = dupScanning_ || dupRecycling_;
    const bool readOnlyMode = dupReport_.rootPath.empty() ? dupMetadataOnly_ : dupReport_.metadataOnly;
    uint64_t selB = dupReport_.TotalSelectedBytes();
    size_t selC = dupReport_.TotalSelectedCount();

    float rightX = w - padX;
    if (dupRecycling_) {
        float px = rightX;
        DrawPillBadge(px, (tb.top + tb.bottom) * 0.5f, sysclean::i18n::Text(L"正在回收"),
                      palette_.accent, palette_.accentSoft, false);
        rightX = px - 8.0f;
    } else if (!dupBusy && !dupReport_.metadataOnly && !dupReport_.rootPath.empty() && selC > 0) {
        std::wstring cleanLbl = sysclean::i18n::Text(L"移至回收站 (") + FormatBytes(selB) + L")";
        float cw = measureBtn(cleanLbl, 130.0f, 240.0f);
        D2D1_RECT_F cleanBtn = D2D1::RectF(rightX - cw, tb.top + 11.0f, rightX, tb.bottom - 11.0f);
        int ci = static_cast<int>(hits_.size());
        hits_.push_back({cleanBtn, HitKind::DupCleanSelected, -1, -1});
        DrawButton(cleanBtn, cleanLbl.c_str(), true, false, hoveredHit_ == ci, fmtBadge_);
        rightX = cleanBtn.left - 8.0f;

        std::wstring clrLbl = sysclean::i18n::Text(L"取消全选");
        float clrw = measureBtn(clrLbl, 76.0f, 140.0f);
        D2D1_RECT_F clrBtn = D2D1::RectF(rightX - clrw, tb.top + 11.0f, rightX, tb.bottom - 11.0f);
        int cli = static_cast<int>(hits_.size());
        hits_.push_back({clrBtn, HitKind::SpaceDupClearSelection, -1, -1});
        DrawButton(clrBtn, clrLbl.c_str(), false, false, hoveredHit_ == cli, fmtBadge_);
        rightX = clrBtn.left - 10.0f;
    } else if (readOnlyMode) {
        float px = rightX;
        DrawPillBadge(px, (tb.top + tb.bottom) * 0.5f, sysclean::i18n::Text(L"只读预览 · 未验证内容"),
                      palette_.moderate, palette_.moderateSoft, false);
        rightX = px - 8.0f;
    }

    DrawTextLine(sysclean::i18n::Text(readOnlyMode ? L"大文件与同大小候选（只读）" : L"大文件与内容已验证重复文件"),
                 D2D1::RectF(left + padX, tb.top, rightX, tb.bottom), fmtTitle_, palette_.textPrimary);

    D2D1_RECT_F view = D2D1::RectF(left, tb.bottom, w, bottom);
    rt_->PushAxisAlignedClip(view, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    const float viewW = w - padX * 2.0f - 8.0f;
    const float startY = view.top + 14.0f;
    float y = startY - dupScrollOffset_;

    // Recycling progress card
    if (dupRecycling_) {
        D2D1_RECT_F card = D2D1::RectF(left + padX, view.top + 18.0f, left + padX + viewW, view.top + 146.0f);
        FillRounded(card, 8.0f, palette_.cardBg);
        StrokeRounded(card, 8.0f, palette_.border, 1.0f);
        const wchar_t* cancelLbl = sysclean::i18n::Text(L"取消回收");
        float cw = measureBtn(cancelLbl, 108.0f, 180.0f);
        D2D1_RECT_F cancelBtn = D2D1::RectF(card.right - 18.0f - cw, card.top + 14.0f, card.right - 18.0f, card.top + 46.0f);
        int ci = static_cast<int>(hits_.size());
        hits_.push_back({cancelBtn, HitKind::DupCancelScan, -1, -1});
        DrawButton(cancelBtn, cancelLbl, true, true, hoveredHit_ == ci, fmtBadge_);
        DrawTextLine(sysclean::i18n::Text(L"正在将选中的重复文件移入回收站..."),
                     D2D1::RectF(card.left + 18.0f, card.top + 16.0f, cancelBtn.left - 12.0f, card.top + 44.0f),
                     fmtTitle_, palette_.textPrimary);
        D2D1_RECT_F track = D2D1::RectF(card.left + 18.0f, card.top + 56.0f, card.right - 18.0f, card.top + 64.0f);
        FillRounded(track, 4.0f, palette_.trackBg);
        float tw = track.right - track.left;
        float barW = std::max(60.0f, tw * 0.28f);
        float offset = std::fmod(animPhase_ * 140.0f, std::max(40.0f, tw - barW));
        FillRounded(D2D1::RectF(track.left + offset, track.top, track.left + offset + barW, track.bottom), 4.0f, palette_.accent);
        std::wstring info = sysclean::i18n::Text(L"已选中 ") + FormatCount(selC) + sysclean::i18n::Text(L" 项") + L" · " + FormatBytes(selB);
        DrawTextLine(info, D2D1::RectF(card.left + 18.0f, card.top + 80.0f, card.right - 18.0f, card.top + 106.0f),
                     fmtBody_, palette_.textSecondary);
        dupContentHeight_ = 0.0f;
        rt_->PopAxisAlignedClip();
        return;
    }

    // Scanning progress card
    if (dupScanning_) {
        DupScanProgress progress;
        { std::lock_guard<std::mutex> lock(dupProgressMutex_); progress = dupProgress_; }
        D2D1_RECT_F card = D2D1::RectF(left + padX, view.top + 18.0f, left + padX + viewW, view.top + 146.0f);
        FillRounded(card, 8.0f, palette_.cardBg);
        StrokeRounded(card, 8.0f, palette_.border, 1.0f);
        DrawTextLine(sysclean::i18n::Diagnostic(progress.stage),
                     D2D1::RectF(card.left + 18.0f, card.top + 16.0f, card.right - 18.0f, card.top + 42.0f), fmtTitle_, palette_.textPrimary);
        D2D1_RECT_F track = D2D1::RectF(card.left + 18.0f, card.top + 52.0f, card.right - 18.0f, card.top + 60.0f);
        FillRounded(track, 4.0f, palette_.trackBg);
        float tw = track.right - track.left;
        if (progress.progress01 > 0.01) {
            FillRounded(D2D1::RectF(track.left, track.top, track.left + tw * static_cast<float>(std::clamp(progress.progress01, 0.02, 1.0)), track.bottom), 4.0f, palette_.accent);
        } else {
            float barW = std::max(60.0f, tw * 0.28f);
            float offset = std::fmod(animPhase_ * 140.0f, std::max(40.0f, tw - barW));
            FillRounded(D2D1::RectF(track.left + offset, track.top, track.left + offset + barW, track.bottom), 4.0f, palette_.accent);
        }
        std::wstring stats = sysclean::i18n::Text(L"已扫描文件: ") + FormatCount(static_cast<size_t>(progress.filesScanned)) +
                             L" · " + sysclean::i18n::Text(L"候选文件: ") + FormatCount(static_cast<size_t>(progress.candidateFiles)) +
                             L" · " + sysclean::i18n::Text(L"已哈希: ") + FormatCount(static_cast<size_t>(progress.hashedFiles));
        DrawTextLine(stats, D2D1::RectF(card.left + 18.0f, card.top + 72.0f, card.right - 18.0f, card.top + 96.0f), fmtBody_, palette_.textSecondary);
        DrawTextLine(progress.currentPath, D2D1::RectF(card.left + 18.0f, card.top + 100.0f, card.right - 18.0f, card.top + 124.0f), fmtMono_, palette_.textMuted);
        dupContentHeight_ = 0.0f;
        rt_->PopAxisAlignedClip();
        return;
    }

    // Responsive Coverage & Safety Card
    if (!dupReport_.rootPath.empty()) {
        const auto& r = dupReport_;
        const int cols = (viewW >= 820.0f) ? 3 : 2;
        const float colW = (viewW - 24.0f) / static_cast<float>(cols);
        const float covH = (cols == 3) ? 128.0f : 168.0f;
        D2D1_RECT_F cov = D2D1::RectF(left + padX, y, left + padX + viewW, y + covH);
        if (cov.bottom >= view.top && cov.top <= view.bottom) {
            FillRounded(cov, 8.0f, palette_.cardBg);
            StrokeRounded(cov, 8.0f, palette_.border, 1.0f);

            const wchar_t* stText = sysclean::i18n::Text(r.cancelled ? L"已取消" : (r.complete ? L"完整" : L"不完整"));
            Color stFg = r.complete ? palette_.safe : (r.cancelled ? palette_.deep : palette_.moderate);
            Color stBg = r.complete ? palette_.safeSoft : (r.cancelled ? palette_.deepSoft : palette_.moderateSoft);
            float px = cov.right - 12.0f;
            DrawPillBadge(px, cov.top + 20.0f, stText, stFg, stBg, false);
            if (r.truncated || r.largeResultsLimited || r.groupsLimited) {
                DrawPillBadge(px, cov.top + 20.0f, sysclean::i18n::Text(L"受上限限制"), palette_.moderate, palette_.moderateSoft, false);
            }
            DrawTextLine(std::wstring(sysclean::i18n::Text(L"扫描范围: ")) + r.rootPath,
                         D2D1::RectF(cov.left + 12.0f, cov.top + 9.0f, px - 8.0f, cov.top + 31.0f), fmtMono_, palette_.textPrimary);

            std::vector<std::wstring> metrics = {
                std::wstring(sysclean::i18n::Text(L"已访问目录: ")) + std::to_wstring(r.directoriesScanned),
                std::wstring(sysclean::i18n::Text(L"权限拒绝: ")) + std::to_wstring(r.permissionErrors),
                std::wstring(sysclean::i18n::Text(L"扫描错误: ")) + std::to_wstring(r.scanErrors),
                std::wstring(sysclean::i18n::Text(L"重解析或云占位跳过: ")) + std::to_wstring(r.reparseOrCloudSkipped),
                std::wstring(sysclean::i18n::Text(L"跨卷跳过: ")) + std::to_wstring(r.crossVolumeSkipped),
                std::wstring(sysclean::i18n::Text(L"深度限制跳过: ")) + std::to_wstring(r.depthSkipped),
                std::wstring(sysclean::i18n::Text(L"读取内容文件数: ")) + std::to_wstring(r.contentFilesRead),
                std::wstring(sysclean::i18n::Text(L"内容读取错误: ")) + std::to_wstring(r.contentReadErrors),
                std::wstring(sysclean::i18n::Text(L"硬链接跳过: ")) + std::to_wstring(r.hardlinksSkipped),
            };
            float my = cov.top + 38.0f;
            for (size_t i = 0; i < metrics.size(); ++i) {
                int c = static_cast<int>(i) % cols;
                int row = static_cast<int>(i) / cols;
                DrawTextLine(metrics[i],
                             D2D1::RectF(cov.left + 12.0f + c * colW, my + row * 20.0f,
                                         cov.left + 12.0f + (c + 1) * colW - 8.0f, my + (row + 1) * 20.0f),
                             fmtCaption_, palette_.textSecondary);
            }
            const wchar_t* safetyNote = r.cancelled
                                            ? sysclean::i18n::Text(L"已取消扫描，以下仅显示已采集的部分结果（只读）。")
                                            : (!r.complete
                                                   ? sysclean::i18n::Text(L"扫描覆盖不完整，当前结果仅供只读查看。")
                                                   : (r.metadataOnly
                                                          ? sysclean::i18n::Text(L"未验证同大小候选禁止勾选、回收或计为可释放空间。")
                                                          : sysclean::i18n::Text(L"仅限已验证且未受保护的重复副本；移入回收站后需清空才会实际释放空间。")));
            DrawTextLine(safetyNote,
                         D2D1::RectF(cov.left + 12.0f, cov.bottom - 26.0f, cov.right - 12.0f, cov.bottom - 6.0f),
                         fmtCaption_, (!r.complete || r.metadataOnly) ? palette_.moderate : palette_.textMuted);
        }
        y += covH + 12.0f;
    }

    // Same-size candidates / Verified duplicate groups
    for (size_t gi = 0; dupViewCandidates_ && gi < dupReport_.duplicateGroups.size(); ++gi) {
        const auto& g = dupReport_.duplicateGroups[gi];
        const float groupH = 38.0f + static_cast<float>(g.files.size()) * 36.0f + 8.0f;
        D2D1_RECT_F card = D2D1::RectF(left + padX, y, left + padX + viewW, y + groupH);
        if (card.bottom >= view.top - 16.0f && card.top <= view.bottom + 16.0f) {
            FillRounded(card, 8.0f, palette_.cardBg);
            StrokeRounded(card, 8.0f, palette_.border, 1.0f);

            std::wstring hdr = std::wstring(sysclean::i18n::Text(g.contentVerified ? L"已验证重复组 #" : L"同大小候选组 #")) +
                               std::to_wstring(gi + 1) + L" · " + sysclean::i18n::Text(L"单文件 ") +
                               FormatBytes(g.fileSizeBytes) + L" (" + std::to_wstring(g.files.size()) + sysclean::i18n::Text(L" 份)");
            if (g.contentVerified) {
                std::wstring shortSha = g.sha256Hex.size() >= 16
                                            ? Utf8ToWide(g.sha256Hex.substr(0, 12) + "..." + g.sha256Hex.substr(g.sha256Hex.size() - 4))
                                            : Utf8ToWide(g.sha256Hex);
                hdr += L" | SHA-256: " + shortSha + L" · " + sysclean::i18n::Text(L"重复副本逻辑大小: ") + FormatBytes(g.WastedBytes());
            } else {
                hdr += L" · " + std::wstring(sysclean::i18n::Text(L"未验证内容，禁止清理"));
            }
            DrawTextLine(hdr, D2D1::RectF(card.left + 14.0f, card.top + 8.0f, card.right - 14.0f, card.top + 30.0f),
                         fmtBodyBold_, g.contentVerified ? palette_.accent : palette_.moderate);

            float iy = card.top + 38.0f;
            const float guideTop = iy;
            size_t first = static_cast<size_t>(std::max(0.0f, (view.top - iy) / 36.0f));
            iy += first * 36.0f;
            float guideBot = iy;
            for (size_t fi = first; fi < g.files.size() && iy < view.bottom; ++fi) {
                const auto& f = g.files[fi];
                D2D1_RECT_F row = D2D1::RectF(card.left + 28.0f, iy, card.right - 10.0f, iy + 32.0f);
                D2D1_RECT_F cb = D2D1::RectF(row.left + 6.0f, row.top + 7.0f, row.left + 24.0f, row.top + 25.0f);

                const bool selectAllowed = !dupBusy && !dupReport_.metadataOnly && dupReport_.complete &&
                                           dupReport_.policyAvailable && g.contentVerified &&
                                           !f.isOriginal && !f.isProgramAsset && !f.cleanupProtected;
                int ti = -1;
                if (selectAllowed) {
                    ti = PushClippedHit(row, view, HitKind::DupToggleItem, static_cast<int>(gi), static_cast<int>(fi));
                }

                FillRounded(row, 5.0f, (selectAllowed && ti >= 0 && hoveredHit_ == ti) ? palette_.itemRowHoverBg : palette_.itemRowBg);
                DrawCheckbox(cb, (selectAllowed && f.selected) ? 2 : 0, !selectAllowed, selectAllowed && ti >= 0 && hoveredHit_ == ti);

                const bool canOpen = space_ui::IsPotentialLocalPath(f.path);
                float rightEnd = row.right - 8.0f;
                if (canOpen) {
                    D2D1_RECT_F op = D2D1::RectF(rightEnd - 24.0f, row.top + 4.0f, rightEnd, row.bottom - 4.0f);
                    int oi = PushClippedHit(op, view, HitKind::SpaceDupOpenPath, static_cast<int>(gi), static_cast<int>(fi));
                    DrawTextLine(L"↗", op, fmtCenterBtn_, oi >= 0 && hoveredHit_ == oi ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
                    rightEnd = op.left - 6.0f;
                }
                D2D1_RECT_F cp = D2D1::RectF(rightEnd - 44.0f, row.top + 4.0f, rightEnd, row.bottom - 4.0f);
                int cpi = PushClippedHit(cp, view, HitKind::SpaceDupCopyPath, static_cast<int>(gi), static_cast<int>(fi));
                DrawTextLine(sysclean::i18n::Text(L"复制"), cp, fmtCaption_, cpi >= 0 && hoveredHit_ == cpi ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
                rightEnd = cp.left - 8.0f;

                std::wstring tag = sysclean::i18n::Text(!g.contentVerified ? L"未验证（只读）"
                                                        : f.isOriginal ? L"原始保留"
                                                        : (f.isProgramAsset || f.cleanupProtected) ? L"受保护（只读）"
                                                        : !selectAllowed ? L"只读" : L"重复副本");
                float tagW = std::min(126.0f, std::max(84.0f, space_ui::MeasureTextW(dwriteFactory_, fmtCaption_, tag, 140.0f) + 6.0f));
                Color tagCol = f.isOriginal ? palette_.safe : ((f.isProgramAsset || f.cleanupProtected) ? palette_.deep : palette_.moderate);
                DrawTextLine(tag, D2D1::RectF(rightEnd - tagW, row.top, rightEnd, row.bottom),
                             fmtCaption_, tagCol, DWRITE_TEXT_ALIGNMENT_TRAILING);

                DrawTextLine(f.path, D2D1::RectF(cb.right + 10.0f, row.top, rightEnd - tagW - 10.0f, row.bottom), fmtMono_, palette_.textPrimary);
                guideBot = std::max(guideBot, row.bottom - 2.0f);
                iy += 36.0f;
            }
            if (guideBot > guideTop) {
                brush_->SetColor(palette_.divider.ToD2D());
                rt_->DrawLine(D2D1::Point2F(card.left + 18.0f, guideTop),
                              D2D1::Point2F(card.left + 18.0f, guideBot), brush_, 1.5f);
            }
        }
        y += groupH + 10.0f;
    }

    // Large files tab (table header + virtualized rows + open/copy)
    if (!dupViewCandidates_ && !dupReport_.topLargeFiles.empty()) {
        DrawTextLine(sysclean::i18n::Text(L"当前视图仅显示 ≥ 阈值的最大文件，逻辑大小不等于实际磁盘占用。"),
                     D2D1::RectF(left + padX, y, left + padX + viewW, y + 22.0f), fmtCaption_, palette_.textMuted);
        y += 28.0f;

        const bool showDate = (viewW >= 740.0f);
        const float colSizeW = 96.0f;
        const float colDateW = showDate ? 136.0f : 0.0f;
        const float colActW = 78.0f;

        D2D1_RECT_F th = D2D1::RectF(left + padX, y, left + padX + viewW, y + 32.0f);
        if (th.bottom >= view.top && th.top <= view.bottom) {
            FillRounded(th, 6.0f, palette_.headerBg);
            DrawTextLine(sysclean::i18n::Text(L"路径"),
                         D2D1::RectF(th.left + 12.0f, th.top, th.right - colActW - colSizeW - colDateW - 20.0f, th.bottom), fmtCaption_, palette_.textMuted);
            if (showDate) {
                DrawTextLine(sysclean::i18n::Text(L"修改时间"),
                             D2D1::RectF(th.right - colActW - colSizeW - colDateW - 12.0f, th.top, th.right - colActW - colSizeW - 12.0f, th.bottom),
                             fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
            }
            DrawTextLine(sysclean::i18n::Text(L"大小"),
                         D2D1::RectF(th.right - colActW - colSizeW - 8.0f, th.top, th.right - colActW - 8.0f, th.bottom),
                         fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
        }
        y += 36.0f;

        const size_t maxLarge = dupReport_.topLargeFiles.size();
        const size_t firstIdx = static_cast<size_t>(std::max(0.0f, (view.top - y) / 38.0f));
        y += static_cast<float>(firstIdx) * 38.0f;
        for (size_t li = firstIdx; li < maxLarge; ++li) {
            if (y > view.bottom + 16.0f) {
                y += static_cast<float>(maxLarge - li) * 38.0f;
                break;
            }
            const auto& lf = dupReport_.topLargeFiles[li];
            D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + viewW, y + 34.0f);
            int ri = PushClippedHit(row, view, HitKind::SpaceDupSelectLarge, static_cast<int>(li), -1);
            bool sel = (dupSelectedLargeIdx_ == static_cast<int>(li));
            FillRounded(row, 6.0f, sel ? palette_.cardActiveBg : (ri >= 0 && hoveredHit_ == ri ? palette_.cardHoverBg : palette_.cardBg));
            StrokeRounded(row, 6.0f, palette_.border, 0.8f);

            const bool canOpen = space_ui::IsPotentialLocalPath(lf.path);
            float rightEnd = row.right - 8.0f;
            if (canOpen) {
                D2D1_RECT_F op = D2D1::RectF(rightEnd - 24.0f, row.top + 5.0f, rightEnd, row.bottom - 5.0f);
                int oi = PushClippedHit(op, view, HitKind::SpaceDupOpenPath, -1, static_cast<int>(li));
                DrawTextLine(L"↗", op, fmtCenterBtn_, oi >= 0 && hoveredHit_ == oi ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
                rightEnd = op.left - 4.0f;
            }
            D2D1_RECT_F cp = D2D1::RectF(rightEnd - 44.0f, row.top + 5.0f, rightEnd, row.bottom - 5.0f);
            int cpi = PushClippedHit(cp, view, HitKind::SpaceDupCopyPath, -1, static_cast<int>(li));
            DrawTextLine(sysclean::i18n::Text(L"复制"), cp, fmtCaption_, cpi >= 0 && hoveredHit_ == cpi ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);

            DrawTextLine(FormatBytes(lf.sizeBytes),
                         D2D1::RectF(row.right - colActW - colSizeW - 8.0f, row.top, row.right - colActW - 8.0f, row.bottom),
                         fmtRightBody_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_TRAILING);
            if (showDate) {
                DrawTextLine(space_ui::FormatDupFileTime(lf.lastModifiedUnix),
                             D2D1::RectF(row.right - colActW - colSizeW - colDateW - 12.0f, row.top, row.right - colActW - colSizeW - 12.0f, row.bottom),
                             fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
            }
            DrawTextLine(lf.path, D2D1::RectF(row.left + 12.0f, row.top, row.right - colActW - colSizeW - colDateW - 18.0f, row.bottom),
                         fmtMono_, palette_.textPrimary);
            y += 38.0f;
        }
    }

    // Empty states (Section 07 distinctions)
    const bool viewEmpty = dupViewCandidates_ ? dupReport_.duplicateGroups.empty() : dupReport_.topLargeFiles.empty();
    if (viewEmpty) {
        const wchar_t* msg = dupReport_.rootPath.empty()
                                 ? sysclean::i18n::Text(L"未开始扫描；默认仅扫描元数据，不会读取文件内容。")
                                 : (dupReport_.cancelled
                                        ? sysclean::i18n::Text(L"扫描已取消，结果不完整。")
                                        : sysclean::i18n::Text(dupViewCandidates_
                                                                   ? L"当前范围未发现同大小候选或重复组。"
                                                                   : L"当前目录无匹配的大文件。"));
        DrawTextLine(msg, D2D1::RectF(view.left + 20.0f, view.top + 150.0f, view.right - 20.0f, view.top + 190.0f),
                     fmtTitle_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
    }

    dupContentHeight_ = (y + dupScrollOffset_) - startY;

    // Slim scrollbar thumb
    float viewH = view.bottom - view.top;
    if (dupContentHeight_ > viewH) {
        float ratio = viewH / dupContentHeight_;
        float thumbH = std::max(32.0f, viewH * ratio);
        float maxScroll = dupContentHeight_ - viewH + 28.0f;
        float posRatio = maxScroll > 0.0f ? (dupScrollOffset_ / maxScroll) : 0.0f;
        float ty = view.top + (viewH - thumbH) * std::clamp(posRatio, 0.0f, 1.0f);
        FillRounded(D2D1::RectF(w - 10.0f, ty + 2.0f, w - 4.0f, ty + thumbH - 2.0f), 3.0f, palette_.scrollThumb);
    }

    rt_->PopAxisAlignedClip();
}
