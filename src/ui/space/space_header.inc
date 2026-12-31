void MainWindow::DrawSpaceHeader(float w) {
    const float pad = DipWidth() < 1000.0f ? 16.0f : 24.0f;
    const bool dup = spaceSubMode_ == SpaceSubMode::DupHunter;
    const bool dupBusy = dupScanning_ || dupRecycling_;
    const wchar_t* ctaText = sysclean::i18n::Text(
        dup ? (dupRecycling_ ? L"取消回收" : (dupScanning_ ? L"取消重复扫描" : (dupMetadataOnly_ ? L"扫描元数据" : L"验证内容…")))
            : (spaceScanning_ ? L"取消快照扫描" : L"新建空间快照"));
    const float ctaW = std::clamp(space_ui::MeasureTextW(dwriteFactory_, fmtCenterBtn_, ctaText, 320.0f) + 30.0f,
                                  132.0f, std::max(148.0f, w * 0.36f));
    D2D1_RECT_F cta = D2D1::RectF(w - pad - ctaW, 22.0f, w - pad, 58.0f);
    const float textRight = cta.left - 14.0f;

    DrawTextLine(sysclean::i18n::Text(dup ? L"大文件与去重" : L"空间快照"),
                 D2D1::RectF(pad, 15.0f, textRight, 48.0f), fmtPage_, palette_.textPrimary);

    std::wstring sub = dup
                           ? sysclean::i18n::Text(L"按所选范围扫描大文件和同大小候选")
                           : sysclean::i18n::Text(L"选择根目录并创建快照，比较空间变化");
    if (dupRecycling_) {
        sub = sysclean::i18n::Text(L"正在将选中的重复文件移入回收站...");
    } else if (dupScanning_) {
        DupScanProgress progress;
        { std::lock_guard<std::mutex> lock(dupProgressMutex_); progress = dupProgress_; }
        sub = sysclean::i18n::Diagnostic(progress.stage) + L" · " + progress.currentPath;
    } else if (spaceScanning_) {
        SpaceScanProgress progress;
        { std::lock_guard<std::mutex> lock(spaceProgressMutex_); progress = spaceProgress_; }
        sub = sysclean::i18n::Text(L"已扫描 ") + FormatCount(static_cast<size_t>(progress.filesScanned)) +
              sysclean::i18n::Text(L" 文件 · ") + progress.currentDir;
    }
    DrawTextLine(sub, D2D1::RectF(pad, 49.0f, textRight, 72.0f), fmtCaption_, palette_.textSecondary);

    int idx = static_cast<int>(hits_.size());
    hits_.push_back({cta, dup ? (dupBusy ? HitKind::DupCancelScan : HitKind::DupStartScan)
                              : (spaceScanning_ ? HitKind::SpaceCancelSnapshot : HitKind::SpaceStartSnapshot),
                     -1, -1});
    DrawButton(cta, ctaText, true, dup ? dupBusy : spaceScanning_, hoveredHit_ == idx, fmtBadge_);
}

void MainWindow::DrawSpaceSidebar(float h) {
    (void)h;
    const float w = ContentWidth();
    const float pad = DipWidth() < 1000.0f ? 16.0f : 24.0f;
    const float innerR = w - pad;
    float y = kHeaderHeight + 8.0f;

    auto button = [&](D2D1_RECT_F r, HitKind kind, const wchar_t* label, bool active = false, int a = -1, bool disabled = false) {
        int i = static_cast<int>(hits_.size());
        if (!disabled) hits_.push_back({r, kind, a, -1});
        DrawButton(r, label, active, false, !disabled && hoveredHit_ == i, fmtBadge_, disabled);
    };
    auto btnW = [&](const std::wstring& s, float minW = 64.0f, float maxW = 280.0f) {
        return std::clamp(space_ui::MeasureTextW(dwriteFactory_, fmtBadge_, s, 360.0f) + 24.0f, minW, maxW);
    };

    // Row 1: target drive menu + browse folder button
    const std::wstring targetLbl = sysclean::i18n::Text(L"选择扫描目标");
    const std::wstring pickLbl = sysclean::i18n::Text(L"选择指定文件夹...");
    const float pickW = btnW(pickLbl, 130.0f, std::min(220.0f, (innerR - pad) * 0.45f));
    const float targetW = btnW(targetLbl, 120.0f, std::min(220.0f, innerR - pad - pickW - 8.0f));
    const bool dupBusy = dupScanning_ || dupRecycling_;
    const bool busy = spaceScanning_ || dupBusy;
    button(D2D1::RectF(pad, y, pad + targetW, y + 30.0f), HitKind::SpaceTargetMenu, targetLbl.c_str(), false, -1, busy);
    button(D2D1::RectF(innerR - pickW, y, innerR, y + 30.0f), HitKind::SpacePickFolder, pickLbl.c_str(), false, -1, busy);

    // Row 2: current root path (middle-ellipsized)
    y += 35.0f;
    std::wstring pathPrefix = sysclean::i18n::Text(L"当前: ");
    float prefixW = space_ui::MeasureTextW(dwriteFactory_, fmtCaption_, pathPrefix, 120.0f);
    std::wstring rightMeta;
    if (spaceSubMode_ == SpaceSubMode::SnapshotDiff) {
        if (diffTree_.hasBaseline && diffTree_.oldTimestampUnix > 0) {
            rightMeta = sysclean::i18n::Text(L"基线时间: ") + FormatUnixTimestampShort(diffTree_.oldTimestampUnix);
        } else if (!snapshots_.empty()) {
            rightMeta = sysclean::i18n::Text(L"仅一次快照，请建立基线");
        }
    } else {
        rightMeta = sysclean::i18n::Text(dupMetadataOnly_ ? L"只读预览 · 未验证内容" : L"内容校验（读取字节）");
    }
    float metaW = rightMeta.empty() ? 0.0f : std::min((innerR - pad) * 0.48f, space_ui::MeasureTextW(dwriteFactory_, fmtCaption_, rightMeta, 360.0f) + 8.0f);
    DrawTextLine(pathPrefix, D2D1::RectF(pad, y, pad + prefixW + 4.0f, y + 22.0f), fmtCaption_, palette_.textSecondary);
    DrawTextLine(spaceRootPath_, D2D1::RectF(pad + prefixW + 2.0f, y, innerR - metaW - (metaW > 0.0f ? 8.0f : 0.0f), y + 22.0f),
                 fmtMono_, palette_.textPrimary);
    if (!rightMeta.empty()) {
        DrawTextLine(rightMeta, D2D1::RectF(innerR - metaW, y, innerR, y + 22.0f),
                     fmtCaption_, (spaceSubMode_ == SpaceSubMode::DupHunter && dupMetadataOnly_) ? palette_.moderate : palette_.textMuted,
                     DWRITE_TEXT_ALIGNMENT_TRAILING);
    }

    // Row 3: context controls
    y += 27.0f;
    if (spaceSubMode_ == SpaceSubMode::SnapshotDiff) {
        // Right-aligned standalone window buttons (required by smoke checks in SnapshotDiff)
        const std::wstring mapWinLbl = sysclean::i18n::Text(L"矩形图") + std::wstring(L" ↗");
        const std::wstring grwWinLbl = sysclean::i18n::Text(L"异常增长") + std::wstring(L" ↗");
        const float mapWinW = btnW(mapWinLbl, 76.0f, 156.0f);
        const float grwWinW = btnW(grwWinLbl, 84.0f, 168.0f);
        const D2D1_RECT_F grwWinRect = D2D1::RectF(innerR - grwWinW, y, innerR, y + 30.0f);
        const D2D1_RECT_F mapWinRect = D2D1::RectF(grwWinRect.left - 6.0f - mapWinW, y, grwWinRect.left - 6.0f, y + 30.0f);
        button(mapWinRect, HitKind::OpenMap, mapWinLbl.c_str(), false, -1, spaceScanning_);
        button(grwWinRect, HitKind::OpenGrowth, grwWinLbl.c_str(), false, -1, spaceScanning_);

        const float leftLimit = mapWinRect.left - 10.0f;
        const bool hasSnaps = !snapshots_.empty();
        const std::wstring mgrLbl = sysclean::i18n::Text(L"管理快照");
        const float mgrW = hasSnaps ? btnW(mgrLbl, 78.0f, 150.0f) : 0.0f;

        std::wstring base = sysclean::i18n::Text(L"基准: ");
        base += (baselineSnapIndex_ >= 0 && static_cast<size_t>(baselineSnapIndex_) < snapshots_.size())
                    ? FormatUnixTimestampShort(snapshots_[baselineSnapIndex_].timestampUnix)
                    : sysclean::i18n::Text(L"暂无基准");
        const float maxBaseW = std::max(100.0f, leftLimit - pad - (hasSnaps ? (mgrW + 6.0f) : 0.0f));
        const float baseW = std::min(maxBaseW, btnW(base, 110.0f, 290.0f));
        button(D2D1::RectF(pad, y, pad + baseW, y + 30.0f), HitKind::SpaceNextBaseline, base.c_str(), false, -1, spaceScanning_ || !hasSnaps);
        if (hasSnaps && pad + baseW + 6.0f + mgrW <= leftLimit + 1.0f) {
            button(D2D1::RectF(pad + baseW + 6.0f, y, pad + baseW + 6.0f + mgrW, y + 30.0f),
                   HitKind::SpaceManageSnapshots, mgrLbl.c_str(), false, -1, spaceScanning_);
        }

        // Row 4: inline Snapshot Diff underline tabs
        y += 38.0f;
        auto viewTab = [&](float& tx, const wchar_t* text, int mode) {
            float tw = std::clamp(space_ui::MeasureTextW(dwriteFactory_, fmtBadge_, text, 200.0f) + 22.0f, 74.0f, 180.0f);
            D2D1_RECT_F rect = D2D1::RectF(tx, y, tx + tw, y + 30.0f);
            int hi = static_cast<int>(hits_.size());
            hits_.push_back({rect, HitKind::SpaceViewTab, mode, -1});
            DrawTab(rect, text, spaceViewMode_ == mode, hoveredHit_ == hi);
            tx += tw + 6.0f;
        };
        float tx = pad;
        viewTab(tx, sysclean::i18n::Text(L"明细列表"), 0);
        viewTab(tx, sysclean::i18n::Text(L"矩形图"), 1);
        viewTab(tx, sysclean::i18n::Text(L"异常增长"), 2);

        if (tx + 120.0f < innerR && !snapshots_.empty()) {
            std::wstring snapInfo = sysclean::i18n::Text(L"快照列表") + std::wstring(L": ") + std::to_wstring(snapshots_.size());
            DrawTextLine(snapInfo, D2D1::RectF(tx + 8.0f, y, innerR, y + 30.0f), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
        }
    } else {
        // DupHunter Row 3: min size buttons + scan mode toggle
        const wchar_t* labels[] = {L"1 MB", L"10 MB", L"50 MB", L"100 MB"};
        const uint64_t vals[] = {1048576ULL, 10485760ULL, 52428800ULL, 104857600ULL};
        float sx = pad;
        for (int i = 0; i < 4; ++i) {
            float bw = btnW(labels[i], 58.0f, 78.0f);
            button(D2D1::RectF(sx, y, sx + bw, y + 30.0f), HitKind::DupSetMinSize, labels[i], dupMinSizeBytes_ == vals[i], i, dupBusy);
            sx += bw + 6.0f;
        }
        const std::wstring modeLbl = sysclean::i18n::Text(dupMetadataOnly_ ? L"仅元数据（默认）" : L"内容校验（读取字节）");
        const float maxModeW = std::max(120.0f, innerR - sx - 6.0f);
        const float modeW = std::min(maxModeW, btnW(modeLbl, 148.0f, 260.0f));
        button(D2D1::RectF(sx + 6.0f, y, sx + 6.0f + modeW, y + 30.0f), HitKind::DupToggleMode, modeLbl.c_str(), !dupMetadataOnly_, -1, dupBusy);

        // Row 4: Large files vs Same-size candidates underline tabs
        y += 38.0f;
        std::wstring largeTab = sysclean::i18n::Text(L"大文件");
        if (!dupReport_.topLargeFiles.empty()) largeTab += L" (" + FormatCount(dupReport_.topLargeFiles.size()) + L")";
        std::wstring candTab = sysclean::i18n::Text(L"同大小候选");
        if (!dupReport_.duplicateGroups.empty()) candTab += L" (" + FormatCount(dupReport_.duplicateGroups.size()) + L")";

        auto dupTab = [&](float& tx, const std::wstring& text, bool active, int index) {
            float tw = std::clamp(space_ui::MeasureTextW(dwriteFactory_, fmtBadge_, text, 260.0f) + 24.0f, 88.0f, 240.0f);
            D2D1_RECT_F rect = D2D1::RectF(tx, y, tx + tw, y + 30.0f);
            int hi = static_cast<int>(hits_.size());
            hits_.push_back({rect, HitKind::DupViewTab, index, -1});
            DrawTab(rect, text.c_str(), active, hoveredHit_ == hi);
            tx += tw + 8.0f;
        };
        float tx = pad;
        dupTab(tx, largeTab, !dupViewCandidates_, 0);
        dupTab(tx, candTab, dupViewCandidates_, 1);
    }

    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(0.0f, kHeaderHeight + 149.5f), D2D1::Point2F(w, kHeaderHeight + 149.5f), brush_, 1.0f);
}

bool MainWindow::HandleSpaceViewClick(const HitRect& hit) {
    auto& cache = spaceCache_;
    switch (hit.kind) {
        case HitKind::DupViewTab:
            dupViewCandidates_ = hit.indexA != 0;
            dupScrollOffset_ = 0.0f;
            dupSelectedLargeIdx_ = -1;
            return true;
        case HitKind::SpaceSelectRow:
            spaceSelectedNode_ = hit.indexA;
            if (hit.indexA >= 0 && static_cast<size_t>(hit.indexA) < diffTree_.nodes.size()) {
                const auto& dn = diffTree_.nodes[hit.indexA];
                cache.selectedPath = dn.isSmallFilesAggregate ? L"" : diffTree_.BuildFullPath(static_cast<uint32_t>(hit.indexA));
                cache.selectedIsFile = dn.isFile;
                cache.selectedIsValid = !dn.isSmallFilesAggregate && space_ui::IsValidExistingPath(cache.selectedPath);
            }
            return true;
        case HitKind::SpaceViewTab:
            spaceViewMode_ = std::clamp(hit.indexA, 0, 2);
            cache.selectedPath.clear();
            cache.selectedIsValid = false;
            spaceSelectedNode_ = spaceGrowthSelectedIdx_ = -1;
            spaceScrollOffset_ = 0.0f;
            spaceSelectedMapIdx_ = -1;
            return true;
        case HitKind::SpaceToggleTreemapDiff:
            spaceTreemapDiff_ = !spaceTreemapDiff_;
            return true;
        case HitKind::SpaceDetailTab:
            spaceDetailLarge_ = (hit.indexA != 0);
            spaceScrollOffset_ = 0.0f;
            return true;
        case HitKind::SpaceTreemapItem:
            spaceSelectedMapIdx_ = hit.indexA;
            if (hit.indexA >= 0 && static_cast<size_t>(hit.indexA) < cache.treemap.items.size()) {
                const auto& it = cache.treemap.items[hit.indexA];
                spaceSelectedNode_ = (!it.isGrouped && it.nodeIdx != kInvalidNode) ? static_cast<int>(it.nodeIdx) : -1;
                cache.selectedPath = it.isGrouped ? L"" : it.fullPath;
                cache.selectedIsFile = (it.kind == VisualItemKind::File);
                cache.selectedIsValid = !it.isGrouped && space_ui::IsValidExistingPath(it.fullPath);
            }
            return true;
        case HitKind::SpaceOpenSelectedDir: {
            std::wstring p = cache.selectedPath;
            bool isFile = cache.selectedIsFile;
            if (p.empty() && spaceSelectedNode_ >= 0 && static_cast<size_t>(spaceSelectedNode_) < diffTree_.nodes.size()) {
                const auto& dn = diffTree_.nodes[spaceSelectedNode_];
                if (!dn.isSmallFilesAggregate) {
                    p = diffTree_.BuildFullPath(static_cast<uint32_t>(spaceSelectedNode_));
                    isFile = dn.isFile;
                }
            }
            if (space_ui::IsValidExistingPath(p)) {
                OpenPathInExplorer(p, isFile);
            } else {
                spaceStatusText_ = sysclean::i18n::Text(L"路径不存在或为聚合项，无法打开目录。");
            }
            return true;
        }
        case HitKind::SpaceCopySelectedPath: {
            std::wstring p;
            if (hit.indexA >= 0 && static_cast<size_t>(hit.indexA) < cache.treemap.items.size()) {
                p = cache.treemap.items[hit.indexA].fullPath;
            }
            if (p.empty()) p = cache.selectedPath;
            if (p.empty() && spaceSelectedNode_ >= 0 && static_cast<size_t>(spaceSelectedNode_) < diffTree_.nodes.size()) {
                p = diffTree_.BuildFullPath(static_cast<uint32_t>(spaceSelectedNode_));
            }
            if (p.empty()) p = spaceRootPath_;
            if (space_ui::CopyTextToClipboard(hwnd_, p)) {
                spaceStatusText_ = sysclean::i18n::Text(L"已复制路径: ") + p;
            }
            return true;
        }
        case HitKind::SpaceSelectTopFile:
            if (hit.indexA >= 0 && static_cast<size_t>(hit.indexA) < cache.stats.topLargeFiles.size()) {
                const auto& lf = cache.stats.topLargeFiles[hit.indexA];
                cache.selectedPath = lf.fullPath;
                cache.selectedIsFile = true;
                cache.selectedIsValid = space_ui::IsValidExistingPath(lf.fullPath);
                spaceSelectedMapIdx_ = -1;
                spaceSelectedNode_ = -1;
                spaceStatusText_ = lf.name + L" · " + FormatBytes(lf.bytes) + L" · " + lf.fullPath;
            }
            return true;
        case HitKind::SpaceSplitRatioMenu: {
            std::vector<std::wstring> labels = {L"55% / 45%", L"64% / 36%", L"72% / 28%"};
            const int ratios[] = {55, 64, 72};
            int checked = (spaceSplitPct_ == 55) ? 0 : (spaceSplitPct_ == 72 ? 2 : 1);
            POINT pt{static_cast<LONG>(hit.rect.left * dpi_ / 96.0f), static_cast<LONG>(hit.rect.bottom * dpi_ / 96.0f)};
            ClientToScreen(hwnd_, &pt);
            int choice = Popup(labels, checked, pt);
            if (choice >= 1 && choice <= 3) spaceSplitPct_ = ratios[choice - 1];
            return true;
        }
        case HitKind::SpaceGrowthThrToggle:
            spaceGrowthThrOpen_ = !spaceGrowthThrOpen_;
            return true;
        case HitKind::SpaceGrowthThrPreset: {
            POINT pt{static_cast<LONG>(hit.rect.left * dpi_ / 96.0f), static_cast<LONG>(hit.rect.bottom * dpi_ / 96.0f)};
            ClientToScreen(hwnd_, &pt);
            if (hit.indexA == 0) {
                const uint32_t vals[] = {128, 256, 512, 1024, 2048, 4096};
                std::vector<std::wstring> labels;
                int checked = -1;
                for (size_t i = 0; i < 6; ++i) {
                    if (spaceGrowthThrAbsMiB_ == vals[i]) checked = static_cast<int>(i);
                    labels.push_back(std::to_wstring(vals[i]) + L" MiB");
                }
                int c = Popup(labels, checked, pt);
                if (c >= 1 && c <= 6) spaceGrowthThrAbsMiB_ = vals[c - 1];
            } else if (hit.indexA == 1) {
                const uint32_t vals[] = {32, 64, 128, 256, 512, 1024};
                std::vector<std::wstring> labels;
                int checked = -1;
                for (size_t i = 0; i < 6; ++i) {
                    if (spaceGrowthThrRelMiB_ == vals[i]) checked = static_cast<int>(i);
                    labels.push_back(std::to_wstring(vals[i]) + L" MiB");
                }
                int c = Popup(labels, checked, pt);
                if (c >= 1 && c <= 6) spaceGrowthThrRelMiB_ = vals[c - 1];
            } else if (hit.indexA == 2) {
                const double vals[] = {10.0, 20.0, 30.0, 50.0, 100.0, 200.0};
                std::vector<std::wstring> labels;
                int checked = -1;
                for (size_t i = 0; i < 6; ++i) {
                    if (std::fabs(spaceGrowthThrRelPct_ - vals[i]) < 0.01) checked = static_cast<int>(i);
                    wchar_t b[32] = {};
                    swprintf(b, 32, L"%.0f%%", vals[i]);
                    labels.push_back(b);
                }
                int c = Popup(labels, checked, pt);
                if (c >= 1 && c <= 6) spaceGrowthThrRelPct_ = vals[c - 1];
            }
            return true;
        }
        case HitKind::SpaceGrowthThrToggleAdded:
            spaceGrowthThrAdded_ = !spaceGrowthThrAdded_;
            return true;
        case HitKind::SpaceGrowthThrApply:
            spaceGrowthAppliedAbsMiB_ = spaceGrowthThrAbsMiB_;
            spaceGrowthAppliedRelMiB_ = spaceGrowthThrRelMiB_;
            spaceGrowthAppliedRelPct_ = spaceGrowthThrRelPct_;
            spaceGrowthAppliedAdded_ = spaceGrowthThrAdded_;
            spaceGrowthSelectedIdx_ = -1;
            spaceScrollOffset_ = 0.0f;
            spaceStatusText_ = space_ui::FormatThresholdSummary(spaceGrowthAppliedAbsMiB_, spaceGrowthAppliedRelMiB_,
                                                                spaceGrowthAppliedRelPct_, spaceGrowthAppliedAdded_);
            return true;
        case HitKind::SpaceGrowthThrReset:
            spaceGrowthThrAbsMiB_ = spaceGrowthAppliedAbsMiB_ = 1024;
            spaceGrowthThrRelMiB_ = spaceGrowthAppliedRelMiB_ = 256;
            spaceGrowthThrRelPct_ = spaceGrowthAppliedRelPct_ = 50.0;
            spaceGrowthThrAdded_ = spaceGrowthAppliedAdded_ = true;
            spaceGrowthSelectedIdx_ = -1;
            spaceScrollOffset_ = 0.0f;
            spaceStatusText_ = space_ui::FormatThresholdSummary(spaceGrowthAppliedAbsMiB_, spaceGrowthAppliedRelMiB_,
                                                                spaceGrowthAppliedRelPct_, spaceGrowthAppliedAdded_);
            return true;
        case HitKind::SpaceGrowthFilterMenu: {
            std::vector<std::wstring> labels = {
                sysclean::i18n::Text(L"全部异动"),
                sysclean::i18n::Text(L"增长热点"),
                sysclean::i18n::Text(L"缩减热点"),
                sysclean::i18n::Text(L"仅新增/移除")
            };
            POINT pt{static_cast<LONG>(hit.rect.left * dpi_ / 96.0f), static_cast<LONG>(hit.rect.bottom * dpi_ / 96.0f)};
            ClientToScreen(hwnd_, &pt);
            int c = Popup(labels, spaceGrowthFilter_, pt);
            if (c >= 1 && c <= 4) {
                spaceGrowthFilter_ = c - 1;
                spaceGrowthSelectedIdx_ = -1;
                spaceScrollOffset_ = 0.0f;
            }
            return true;
        }
        case HitKind::SpaceGrowthSourceSelect:
            spaceGrowthSource_ = (spaceGrowthSource_ == hit.indexA) ? -1 : hit.indexA;
            spaceGrowthSelectedIdx_ = -1;
            spaceScrollOffset_ = 0.0f;
            return true;
        case HitKind::SpaceGrowthClearSource:
            spaceGrowthSource_ = -1;
            spaceGrowthSelectedIdx_ = -1;
            return true;
        case HitKind::SpaceGrowthRowSelect:
            spaceGrowthSelectedIdx_ = hit.indexA;
            if (hit.indexA >= 0 && static_cast<size_t>(hit.indexA) < cache.filteredHotspots.size()) {
                const auto& gh = cache.filteredHotspots[hit.indexA];
                cache.selectedPath = gh.fullPath;
                cache.selectedIsFile = gh.isFile;
                cache.selectedIsValid = !gh.isSmallFilesAggregate && space_ui::IsValidExistingPath(gh.fullPath);
                spaceSelectedNode_ = (gh.diffNodeIdx != kInvalidNode && gh.diffNodeIdx < diffTree_.nodes.size())
                                         ? static_cast<int>(gh.diffNodeIdx) : -1;
            }
            return true;
        case HitKind::SpaceDupSelectLarge:
            dupSelectedLargeIdx_ = hit.indexA;
            return true;
        case HitKind::SpaceDupOpenPath: {
            std::wstring path;
            if (hit.indexA == -1 && hit.indexB >= 0 && static_cast<size_t>(hit.indexB) < dupReport_.topLargeFiles.size()) {
                path = dupReport_.topLargeFiles[hit.indexB].path;
            } else if (hit.indexA >= 0 && static_cast<size_t>(hit.indexA) < dupReport_.duplicateGroups.size()) {
                const auto& g = dupReport_.duplicateGroups[hit.indexA];
                if (hit.indexB >= 0 && static_cast<size_t>(hit.indexB) < g.files.size()) {
                    path = g.files[hit.indexB].path;
                }
            }
            if (space_ui::IsValidExistingPath(path)) OpenPathInExplorer(path, true);
            else spaceStatusText_ = sysclean::i18n::Text(L"路径不存在或为聚合项，无法打开目录。");
            return true;
        }
        case HitKind::SpaceDupCopyPath: {
            std::wstring path;
            if (hit.indexA == -1 && hit.indexB >= 0 && static_cast<size_t>(hit.indexB) < dupReport_.topLargeFiles.size()) {
                path = dupReport_.topLargeFiles[hit.indexB].path;
            } else if (hit.indexA >= 0 && static_cast<size_t>(hit.indexA) < dupReport_.duplicateGroups.size()) {
                const auto& g = dupReport_.duplicateGroups[hit.indexA];
                if (hit.indexB >= 0 && static_cast<size_t>(hit.indexB) < g.files.size()) {
                    path = g.files[hit.indexB].path;
                }
            }
            if (!path.empty() && space_ui::CopyTextToClipboard(hwnd_, path)) {
                spaceStatusText_ = sysclean::i18n::Text(L"已复制路径: ") + path;
            }
            return true;
        }
        case HitKind::SpaceDupClearSelection:
            if (!dupScanning_ && !dupRecycling_) {
                for (auto& g : dupReport_.duplicateGroups) {
                    for (auto& f : g.files) f.selected = false;
                }
            }
            return true;
        case HitKind::SpaceTargetMenu: {
            if (spaceScanning_ || dupScanning_ || dupRecycling_) return true;
            std::vector<std::wstring> labels;
            int checked = -1;
            for (const auto& drive : fixedDrives_) {
                if (EqualsI(NormalizeSnapshotRootPath(spaceRootPath_), NormalizeSnapshotRootPath(drive)))
                    checked = static_cast<int>(labels.size());
                labels.push_back(drive);
            }
            if (spaceSubMode_ == SpaceSubMode::SnapshotDiff) {
                for (const auto& distro : wslDistroNames_) {
                    if (EqualsI(NormalizeSnapshotRootPath(spaceRootPath_), L"WSL://" + distro + L"/"))
                        checked = static_cast<int>(labels.size());
                    labels.push_back(L"WSL: " + distro);
                }
            }
            if (labels.empty()) return true;
            POINT point{static_cast<LONG>(hit.rect.left * dpi_ / 96.0f), static_cast<LONG>(hit.rect.bottom * dpi_ / 96.0f)};
            ClientToScreen(hwnd_, &point);
            int choice = Popup(labels, checked, point);
            if (choice > 0 && static_cast<size_t>(choice) <= fixedDrives_.size())
                HandleHitClick({{}, HitKind::SpaceSelectDrive, choice - 1, -1});
            else if (choice > static_cast<int>(fixedDrives_.size()) && static_cast<size_t>(choice) <= labels.size())
                HandleHitClick({{}, HitKind::SpaceSelectWslDrive, choice - 1 - static_cast<int>(fixedDrives_.size()), -1});
            return true;
        }
        case HitKind::SpaceNextBaseline:
        case HitKind::SpaceManageSnapshots: {
            if (spaceScanning_ || snapshots_.empty()) return true;
            const bool manage = hit.kind == HitKind::SpaceManageSnapshots;
            std::vector<std::wstring> labels;
            size_t first = manage ? 0 : 1;
            for (size_t i = first; i < snapshots_.size(); ++i) {
                labels.push_back(FormatUnixTimestampShort(snapshots_[i].timestampUnix) + L" · " +
                                 FormatBytes(snapshots_[i].rootTotalBytes) +
                                 (i == 0 ? sysclean::i18n::Text(L" · 当前") : L""));
            }
            if (labels.empty()) return true;
            POINT point{static_cast<LONG>(hit.rect.left * dpi_ / 96.0f), static_cast<LONG>(hit.rect.bottom * dpi_ / 96.0f)};
            ClientToScreen(hwnd_, &point);
            int choice = Popup(labels, manage ? -1 : baselineSnapIndex_ - 1, point);
            if (choice <= 0 || static_cast<size_t>(choice) > labels.size()) return true;
            int index = static_cast<int>(first) + choice - 1;
            if (!manage) {
                HandleHitClick({{}, HitKind::SpaceSelectSnapshot, index, -1});
            } else {
                std::wstring msg = std::wstring(sysclean::i18n::Text(L"删除此快照记录？此操作不会删除扫描目录中的文件。")) +
                                   L"\n\n" + labels[choice - 1];
                if (sysclean::i18n::LocalizedMessageBox(hwnd_, msg.c_str(), sysclean::i18n::Text(L"管理快照"),
                                                        MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) == IDYES) {
                    if (DeleteFileW(ToLongPath(snapshots_[index].filePath).c_str())) {
                        currentSnap_ = {}; baseSnap_ = {}; diffTree_ = {};
                        baselineSnapIndex_ = -1; spaceSelectedNode_ = -1; spaceSelectedMapIdx_ = -1;
                        RefreshSnapshotList();
                        RecomputeSpaceDiff();
                    } else {
                        sysclean::i18n::LocalizedMessageBox(hwnd_, sysclean::i18n::Text(L"删除快照失败。"),
                                                            sysclean::i18n::Text(L"管理快照"), MB_OK | MB_ICONERROR);
                    }
                }
            }
            return true;
        }
        default:
            return false;
    }
}

bool MainWindow::HandleSpaceViewDoubleClick(const HitRect& hit) {
    auto& cache = spaceCache_;
    if (hit.kind == HitKind::SpaceSelectRow) {
        if (hit.indexA >= 0 && static_cast<size_t>(hit.indexA) < diffTree_.nodes.size()) {
            const auto& node = diffTree_.nodes[hit.indexA];
            if (!node.isFile && !node.isSmallFilesAggregate) {
                currentDiffNode_ = static_cast<uint32_t>(hit.indexA);
                spaceSelectedNode_ = -1;
                spaceSelectedMapIdx_ = -1;
                spaceScrollOffset_ = 0.0f;
            }
        }
        return true;
    }
    if (hit.kind == HitKind::SpaceTreemapItem) {
        if (hit.indexA >= 0 && static_cast<size_t>(hit.indexA) < cache.treemap.items.size()) {
            const auto& it = cache.treemap.items[hit.indexA];
            if (it.navigable && !it.isGrouped && it.nodeIdx != kInvalidNode && it.nodeIdx < diffTree_.nodes.size()) {
                currentDiffNode_ = it.nodeIdx;
                spaceSelectedNode_ = -1;
                spaceSelectedMapIdx_ = -1;
                spaceScrollOffset_ = 0.0f;
                return true;
            }
        }
        return false;
    }
    if (hit.kind == HitKind::SpaceGrowthRowSelect) {
        if (hit.indexA >= 0 && static_cast<size_t>(hit.indexA) < cache.filteredHotspots.size()) {
            const auto& gh = cache.filteredHotspots[hit.indexA];
            if (gh.diffNodeIdx != kInvalidNode && gh.diffNodeIdx < diffTree_.nodes.size()) {
                const auto& dn = diffTree_.nodes[gh.diffNodeIdx];
                currentDiffNode_ = (dn.isFile || dn.isSmallFilesAggregate)
                                       ? (dn.parentIdx != kInvalidNode ? dn.parentIdx : 0)
                                       : gh.diffNodeIdx;
                spaceViewMode_ = 0;
                spaceSelectedNode_ = static_cast<int>(gh.diffNodeIdx);
                spaceScrollOffset_ = 0.0f;
                return true;
            }
        }
        return false;
    }
    return false;
}
