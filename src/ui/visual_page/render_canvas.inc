    void PopulateCustomSnapCombo() {
        HWND cb = ctl(kIdCustomSnap); SendMessageW(cb, CB_RESETCONTENT, 0, 0);
        for (const auto& m : metas_) {
            std::wstring s = FormatUnixDateTime(m.timestampUnix) + L"  (" + FormatBytes(m.rootTotalBytes) + L")";
            SendMessageW(cb, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(s.c_str()));
        }
        auto chosen = std::find_if(metas_.begin(), metas_.end(), [this](const SnapshotMeta& m) { return !initialBaselinePath_.empty() && m.filePath == initialBaselinePath_; });
        if (chosen != metas_.end()) SendMessageW(cb, CB_SETCURSEL, static_cast<WPARAM>(chosen - metas_.begin()), 0);
        else if (metas_.size() >= 2) SendMessageW(cb, CB_SETCURSEL, static_cast<WPARAM>(metas_.size() - 2), 0);
        else if (!metas_.empty()) SendMessageW(cb, CB_SETCURSEL, 0, 0);
    }

    void PopulateStatsLists() {
        HWND lvTypes = ctl(kIdTypesList);
        SendMessageW(lvTypes, WM_SETREDRAW, FALSE, 0);
        clear(kIdTypesList);
        for (const auto& ts : stats_.typeStats) row(kIdTypesList, {(ts.isUnknownSmallBucket) ? sysclean::i18n::Text(L"未知/小文件聚合") : ts.label, FormatBytes(ts.bytes), FormatPercent(ts.shareRatio), FormatCount(ts.fileCount)});
        SendMessageW(lvTypes, WM_SETREDRAW, TRUE, 0);
        fitListColumns(lvTypes);
        InvalidateRect(lvTypes, nullptr, FALSE);
        set(kIdTypesHdr, sysclean::i18n::Text(L"文件类型分布（共 ") + FormatBytes(stats_.totalBytes) + L"）" + (stats_.hasUnknownSmallBucket ? sysclean::i18n::Text(L" · 小文件 ") + FormatBytes(stats_.unknownSmallBytes) : L""));
        HWND lvLarge = ctl(kIdLargeList);
        SendMessageW(lvLarge, WM_SETREDRAW, FALSE, 0);
        clear(kIdLargeList);
        for (const VisualLargeFile& lf : stats_.topLargeFiles) row(kIdLargeList, {lf.name, FileCategoryLabel(lf.category), FormatBytes(lf.bytes), FormatPercent(lf.shareRatio), lf.relativePath.empty() ? lf.fullPath : lf.relativePath});
        SendMessageW(lvLarge, WM_SETREDRAW, TRUE, 0);
        fitListColumns(lvLarge);
        InvalidateRect(lvLarge, nullptr, FALSE);
        set(kIdLargeHdr, sysclean::i18n::Text(L"Top 100 大文件（已显示 ") + FormatCount(stats_.topLargeFiles.size()) + sysclean::i18n::Text(L" 个）"));
    }
    void PopulateGrowthLists() {
        HWND lvAttr = ctl(kIdAttrList);
        int keepAttrIdx = -1;
        SendMessageW(lvAttr, WM_SETREDRAW, FALSE, 0);
        clear(kIdAttrList);
        for (size_t i = 0; i < growthReport_.attributionTotals.size(); ++i) {
            const auto& a = growthReport_.attributionTotals[i];
            row(kIdAttrList, {a.label, FormatSignedSize(a.netDeltaBytes), FormatBytes(a.growthBytes), FormatBytes(a.shrinkBytes), FormatCount(a.hotspotCount)});
            if (!attributionFilter_.empty() && a.label == attributionFilter_) keepAttrIdx = static_cast<int>(i);
        }
        if (!attributionFilter_.empty()) {
            if (keepAttrIdx >= 0) {
                clearingAttrSelection_ = true;
                ListView_SetItemState(lvAttr, keepAttrIdx, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
                clearingAttrSelection_ = false;
            } else {
                ClearAttributionFilter(false);
            }
        }
        SendMessageW(lvAttr, WM_SETREDRAW, TRUE, 0);
        fitListColumns(lvAttr);
        InvalidateRect(lvAttr, nullptr, FALSE);
        if (growthReport_.valid) {
            wchar_t pb[32]{}; swprintf(pb, 32, L" (%.1f%%)", growthReport_.totalGrowthPercent);
            set(kIdGrowthSummary, sysclean::i18n::Text(L"基线 ") + baselineSel_.baselineDateText + sysclean::i18n::Text(L" → 当前 ") + baselineSel_.currentDateText + sysclean::i18n::Text(L"（间隔 ") + FormatDurationBrief(growthReport_.elapsedSeconds) + L"） · " + FormatBytes(growthReport_.oldTotalBytes) + L" → " + FormatBytes(growthReport_.newTotalBytes) + sysclean::i18n::Text(L" · 净变化 ") + FormatSignedSize(growthReport_.totalDeltaBytes) + pb);
        } else set(kIdGrowthSummary, !growthReport_.errorMessage.empty() ? growthReport_.errorMessage : (metas_.size() < 2 ? sysclean::i18n::Text(L"当前快照不足 2 份，无法对比异常增长；请再创建一份快照后再试。") : L""));
        PopulateHotspotList();
    }
    void PopulateHotspotList() {
        HWND lvHot = ctl(kIdHotspotList);
        SendMessageW(lvHot, WM_SETREDRAW, FALSE, 0);
        selectedPath_.clear();
        displayedHotspots_.clear(); clear(kIdHotspotList);
        if (growthReport_.valid) {
            auto accept = [&](const GrowthHotspot& h) { if (!attributionFilter_.empty() && h.attribution.label != attributionFilter_) return false; return hotspotFilter_ == 1 ? h.deltaBytes > 0 : (hotspotFilter_ == 2 ? h.deltaBytes < 0 : (hotspotFilter_ == 3 ? (h.isNew || h.status == DiffStatus::Added || h.status == DiffStatus::Removed) : true)); };
            for (const auto& h : growthReport_.growthHotspots) if (accept(h)) displayedHotspots_.push_back(h);
            for (const auto& h : growthReport_.shrinkHotspots) if (accept(h)) displayedHotspots_.push_back(h);
            for (const auto& h : displayedHotspots_) row(kIdHotspotList, {DiffStatusLabel(h.status), h.attribution.label.empty() ? AttributionSourceLabel(h.attribution.source) : h.attribution.label, FormatSignedSize(h.deltaBytes), FormatBytes(h.newBytes), FormatBytes(h.oldBytes), FormatGrowthPct(h.growthPercent, h.isNew, h.status), h.fullPath});
        }
        SendMessageW(lvHot, WM_SETREDRAW, TRUE, 0);
        fitListColumns(lvHot);
        InvalidateRect(lvHot, nullptr, FALSE);
        UpdateActionButtons();
    }

    TreemapOptions CurrentOpts() const {
        D2D1_RECT_F rc{}; float cw = 0, ch = 0; CanvasPlotRect(rc, cw, ch);
        return {std::max(100.0f, rc.right - rc.left), std::max(100.0f, rc.bottom - rc.top), 48, 120.0f};
    }

    void LoadSmokeData() {
        auto ds = BuildSyntheticDataset(root_);
        if (root_.empty()) { root_ = ds.root; set(kIdRootLabel, sysclean::i18n::Text(L"根目录：") + root_); }
        metas_ = ds.metas; smokeSnaps_ = std::move(ds.snaps);
        trend_ = BuildTrendFromMetadata(metas_, root_);
        currentSnap_ = smokeSnaps_.back(); baselineSnap_ = smokeSnaps_[1];
        hasCurrentSnap_ = hasBaselineSnap_ = true; baselineMode_ = BaselineMode::Days7;
        SendMessageW(ctl(kIdBaseMode), CB_SETCURSEL, 1, 0);
        baselineSel_ = SelectBaselineSnapshot(metas_, root_, baselineMode_, currentSnap_.timestampUnix);
        growthReport_ = AnalyzeGrowth(baselineSnap_, currentSnap_, thresholds_);
        layout_ = BuildTreemapLayout(currentSnap_, 0, CurrentOpts());
        treemapStale_ = false;
        stats_ = ComputeSubtreeFileStats(currentSnap_, 0, 100);
        ClearAttributionFilter(false);
        PopulateCustomSnapCombo(); PopulateStatsLists(); PopulateGrowthLists(); UpdateTreemapControls();
        set(kIdStatus, sysclean::i18n::Text(L"冒烟模式：已载入 4 份合成快照（无磁盘读写）。"));
        if (canvasHwnd_) InvalidateRect(canvasHwnd_, nullptr, FALSE);
    }

    struct LoadRes {
        std::vector<SnapshotMeta> metas; SpaceTrend trend; BaselineSelection sel;
        SpaceSnapshot curSnap, baseSnap; bool hasCur = false, hasBase = false;
        GrowthReport report; TreemapLayout layout; SubtreeFileStats stats; std::wstring error;
    };

    void StartLoadSnapshots() {
        if (busy()) return;
        if (root_.empty()) { set(kIdStatus, EmptySnapshotHint(root_)); return; }
        set(kIdStatus, sysclean::i18n::Text(L"正在异步读取快照与计算统计..."));
        auto opts = CurrentOpts(); auto rootCopy = root_; auto modeCopy = baselineMode_; auto thrCopy = thresholds_; auto baselinePathCopy = initialBaselinePath_;
        auto res = std::make_shared<LoadRes>();
        async([rootCopy, modeCopy, thrCopy, opts, baselinePathCopy, res]() {
            res->metas = ListSpaceSnapshots(DefaultSnapshotDirectory(), rootCopy);
            std::sort(res->metas.begin(), res->metas.end(), [](const SnapshotMeta& a, const SnapshotMeta& b) { return a.timestampUnix < b.timestampUnix; });
            if (res->metas.empty()) return;
            res->trend = BuildTrendFromMetadata(res->metas, rootCopy);
            std::wstring err; const auto& latest = res->metas.back();
            if (!LoadSpaceSnapshot(latest.filePath, res->curSnap, err)) { res->error = sysclean::i18n::Text(L"读取最新快照失败：") + err; return; }
            res->hasCur = true;
            res->layout = BuildTreemapLayout(res->curSnap, 0, opts);
            res->stats = ComputeSubtreeFileStats(res->curSnap, 0, 100);
            if (res->metas.size() >= 2) {
                res->sel = SelectBaselineSnapshot(res->metas, rootCopy, modeCopy, latest.timestampUnix, 0, baselinePathCopy);
                if (res->sel.found && LoadSpaceSnapshot(res->sel.baseline.filePath, res->baseSnap, err)) {
                    res->hasBase = true; res->report = AnalyzeGrowth(res->baseSnap, res->curSnap, thrCopy);
                } else if (!err.empty()) res->report.errorMessage = sysclean::i18n::Text(L"读取基线快照失败：") + err;
            }
        }, [this, res]() {
            metas_ = std::move(res->metas); trend_ = std::move(res->trend); baselineSel_ = std::move(res->sel);
            hasCurrentSnap_ = res->hasCur; hasBaselineSnap_ = res->hasBase;
            if (hasCurrentSnap_) currentSnap_ = std::move(res->curSnap);
            if (hasBaselineSnap_) baselineSnap_ = std::move(res->baseSnap);
            growthReport_ = std::move(res->report); layout_ = std::move(res->layout); stats_ = std::move(res->stats);
            treemapStale_ = false;
            snapNodeIdx_ = diffNodeIdx_ = 0; treemapDiffMode_ = false; selectedItemIdx_ = hoveredItemIdx_ = -1;
            ClearAttributionFilter(false);
            PopulateCustomSnapCombo(); PopulateStatsLists(); PopulateGrowthLists(); UpdateTreemapControls();
            if (!res->error.empty()) set(kIdStatus, res->error);
            else if (metas_.empty()) set(kIdStatus, sysclean::i18n::Text(L"未找到历史快照，请在「空间快照」页面先创建快照。"));
            else set(kIdStatus, sysclean::i18n::Text(L"已载入 ") + FormatCount(metas_.size()) + sysclean::i18n::Text(L" 份快照 · 最新：") + FormatUnixDateTime(metas_.back().timestampUnix) +
                                sysclean::i18n::Text(L" · 总计 ") + FormatBytes(currentSnap_.nodes.empty() ? 0 : currentSnap_.nodes[0].totalBytes));
            if (canvasHwnd_) InvalidateRect(canvasHwnd_, nullptr, FALSE);
        });
        UpdateActionButtons();
    }

    void ApplyHighlightAfterLayout(bool diffMode) {
        if (!diffMode || highlightDiffNodeIdx_ == kInvalidNode) return;
        selectedItemIdx_ = -1;
        for (size_t i = 0; i < layout_.items.size(); ++i)
            if (layout_.items[i].nodeIdx == highlightDiffNodeIdx_) { selectedItemIdx_ = static_cast<int>(i); break; }
        highlightDiffNodeIdx_ = kInvalidNode;
    }

    void StartRelayoutTreemap() {
        if (!hasCurrentSnap_) return;
        if (busy()) { pendingRelayout_ = true; return; }
        auto opts = CurrentOpts(); bool diffMode = treemapDiffMode_ && growthReport_.valid;
        uint32_t sNode = snapNodeIdx_, dNode = diffNodeIdx_;
        if (smoke_) {
            layout_ = diffMode ? BuildTreemapLayout(growthReport_.diff, dNode, opts) : BuildTreemapLayout(currentSnap_, sNode, opts);
            treemapStale_ = false;
            if (!diffMode) { stats_ = ComputeSubtreeFileStats(currentSnap_, sNode, 100); PopulateStatsLists(); }
            ApplyHighlightAfterLayout(diffMode); UpdateTreemapControls();
            if (canvasHwnd_) InvalidateRect(canvasHwnd_, nullptr, FALSE);
            return;
        }
        auto outL = std::make_shared<TreemapLayout>(); auto outS = std::make_shared<SubtreeFileStats>();
        auto* sp = &currentSnap_; auto* dp = &growthReport_.diff;
        set(kIdStatus, sysclean::i18n::Text(L"正在更新矩形图与统计..."));
        async([diffMode, sp, dp, sNode, dNode, opts, outL, outS]() {
            if (diffMode) *outL = BuildTreemapLayout(*dp, dNode, opts);
            else { *outL = BuildTreemapLayout(*sp, sNode, opts); *outS = ComputeSubtreeFileStats(*sp, sNode, 100); }
        }, [this, diffMode, outL, outS]() {
            layout_ = std::move(*outL);
            treemapStale_ = false;
            if (!diffMode) { stats_ = std::move(*outS); PopulateStatsLists(); }
            ApplyHighlightAfterLayout(diffMode); UpdateTreemapControls();
            set(kIdStatus, sysclean::i18n::Text(L"已更新视图：") + layout_.parentPath);
            if (canvasHwnd_) InvalidateRect(canvasHwnd_, nullptr, FALSE);
            if (pendingRelayout_) { pendingRelayout_ = false; StartRelayoutTreemap(); }
        });
        UpdateActionButtons();
    }

    void ApplyThresholdsAndAnalyze() {
        GrowthThresholds parsed{}; std::wstring err;
        bool incAdded = (SendMessageW(ctl(kIdThrAdded), BM_GETCHECK, 0, 0) == BST_CHECKED);
        if (!ParseThresholds(text(kIdThrAbs), text(kIdThrRelMin), text(kIdThrRelPct), incAdded, parsed, err)) { info(err); return; }
        thresholds_ = parsed;
        ApplyViewVisibility();
        if (metas_.size() < 2 || !hasCurrentSnap_ || busy()) return;
        std::wstring customPath;
        int cSel = static_cast<int>(SendMessageW(ctl(kIdCustomSnap), CB_GETCURSEL, 0, 0));
        if (baselineMode_ == BaselineMode::Custom && cSel >= 0 && static_cast<size_t>(cSel) < metas_.size()) { customPath = metas_[cSel].filePath; initialBaselinePath_ = customPath; }
        if (smoke_) {
            baselineSel_ = SelectBaselineSnapshot(metas_, root_, baselineMode_, currentSnap_.timestampUnix, 0, customPath);
            growthReport_ = GrowthReport{};
            if (baselineSel_.found) {
                bool ok = false;
                for (const auto& sn : smokeSnaps_) if (sn.filePath == baselineSel_.baseline.filePath) { baselineSnap_ = sn; ok = true; break; }
                if (ok) growthReport_ = AnalyzeGrowth(baselineSnap_, currentSnap_, thresholds_);
                else growthReport_.errorMessage = sysclean::i18n::Text(L"未找到匹配的合成基线快照。");
            } else growthReport_.errorMessage = baselineSel_.errorMessage;
            const bool wasDiff = treemapDiffMode_;
            diffNodeIdx_ = 0; selectedItemIdx_ = hoveredItemIdx_ = -1; highlightDiffNodeIdx_ = kInvalidNode;
            if (!growthReport_.valid && treemapDiffMode_) treemapDiffMode_ = false;
            treemapStale_ = true;
            if (wasDiff) layout_.items.clear();
            PopulateGrowthLists(); UpdateTreemapControls();
            if (!growthView_) StartRelayoutTreemap();
            else if (canvasHwnd_) InvalidateRect(canvasHwnd_, nullptr, FALSE);
            return;
        }
        struct AnalyzeRes { BaselineSelection sel; SpaceSnapshot base; bool loaded = false; GrowthReport rep; };
        auto res = std::make_shared<AnalyzeRes>();
        auto metasC = metas_; auto rootC = root_; auto modeC = baselineMode_; auto thrC = thresholds_;
        auto curTs = currentSnap_.timestampUnix; auto* curP = &currentSnap_;
        set(kIdStatus, sysclean::i18n::Text(L"正在按新基线与阈值分析异常增长..."));
        async([metasC, rootC, modeC, curTs, customPath, curP, thrC, res]() {
            res->sel = SelectBaselineSnapshot(metasC, rootC, modeC, curTs, 0, customPath);
            if (!res->sel.found) { res->rep.errorMessage = res->sel.errorMessage; return; }
            std::wstring le;
            if (!LoadSpaceSnapshot(res->sel.baseline.filePath, res->base, le)) { res->rep.errorMessage = sysclean::i18n::Text(L"读取基线快照失败：") + le; return; }
            res->loaded = true; res->rep = AnalyzeGrowth(res->base, *curP, thrC);
        }, [this, res]() {
            baselineSel_ = std::move(res->sel);
            if (res->loaded) { baselineSnap_ = std::move(res->base); hasBaselineSnap_ = true; }
            growthReport_ = std::move(res->rep);
            const bool wasDiff = treemapDiffMode_;
            diffNodeIdx_ = 0; selectedItemIdx_ = hoveredItemIdx_ = -1; highlightDiffNodeIdx_ = kInvalidNode;
            if (!growthReport_.valid && treemapDiffMode_) treemapDiffMode_ = false;
            treemapStale_ = true;
            if (wasDiff) layout_.items.clear();
            PopulateGrowthLists(); UpdateTreemapControls();
            set(kIdStatus, growthReport_.valid ? (sysclean::i18n::Text(L"异常增长分析完成：") + FormatCount(growthReport_.growthHotspots.size()) + sysclean::i18n::Text(L" 项增长 / ") +
                FormatCount(growthReport_.shrinkHotspots.size()) + sysclean::i18n::Text(L" 项缩减")) : growthReport_.errorMessage);
            if (!growthView_) StartRelayoutTreemap();
            else if (canvasHwnd_) InvalidateRect(canvasHwnd_, nullptr, FALSE);
        });
        UpdateActionButtons();
    }

    void DrillTo(uint32_t idx) {
        if (!hasCurrentSnap_) return;
        selectedItemIdx_ = hoveredItemIdx_ = -1;
        if (treemapDiffMode_ && growthReport_.valid) diffNodeIdx_ = (idx < growthReport_.diff.nodes.size()) ? idx : 0;
        else snapNodeIdx_ = (idx < currentSnap_.nodes.size()) ? idx : 0;
        StartRelayoutTreemap();
    }
    void DrillUp() {
        if (treemapDiffMode_ && growthReport_.valid && diffNodeIdx_ > 0 && diffNodeIdx_ < growthReport_.diff.nodes.size()) {
            uint32_t p = growthReport_.diff.nodes[diffNodeIdx_].parentIdx; DrillTo(p == kInvalidNode ? 0 : p);
        } else if (hasCurrentSnap_ && snapNodeIdx_ > 0 && snapNodeIdx_ < currentSnap_.nodes.size()) {
            uint32_t p = currentSnap_.nodes[snapNodeIdx_].parentIdx; DrillTo(p == kInvalidNode ? 0 : p);
        }
    }
    void JumpSelectedHotspotToTreemap() {
        int s = selected(kIdHotspotList);
        if (!growthReport_.valid || s < 0 || static_cast<size_t>(s) >= displayedHotspots_.size()) return;
        const auto& hs = displayedHotspots_[s];
        treemapDiffMode_ = true; diffNodeIdx_ = ResolveJumpDiffNode(growthReport_.diff, hs);
        highlightDiffNodeIdx_ = hs.diffNodeIdx;
        SwitchView(false, false);
        selectedPath_ = hs.fullPath;
        StartRelayoutTreemap();
    }
    void OpenPathInExplorer(const std::wstring& path) {
        if (smoke_ || path.empty()) return;
        if (IsDirectoryRaw(path)) { ShellExecuteW(hwnd, L"open", path.c_str(), nullptr, nullptr, SW_SHOWNORMAL); return; }
        if (PathExistsRaw(path)) { std::wstring a = L"/select,\"" + path + L"\""; ShellExecuteW(hwnd, L"open", L"explorer.exe", a.c_str(), nullptr, SW_SHOWNORMAL); return; }
        std::wstring p = GetParentDir(path);
        if (!p.empty() && IsDirectoryRaw(p)) ShellExecuteW(hwnd, L"open", p.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        else info(sysclean::i18n::Text(L"路径当前不存在：") + path);
    }

    int HitTestMap(float mx, float my) const {
        D2D1_RECT_F r{}; float cw = 0, ch = 0; CanvasPlotRect(r, cw, ch);
        if (mx < r.left || mx >= r.right || my < r.top || my >= r.bottom || layout_.width <= 0.0f || layout_.height <= 0.0f) return -1;
        return layout_.HitTest((mx - r.left) * layout_.width / (r.right - r.left), (my - r.top) * layout_.height / (r.bottom - r.top));
    }

    void OnCanvasMove(float mx, float my) {
        hoverX_ = mx; hoverY_ = my;
        if (growthView_) {
            int best = -1; float bd = 18.0f;
            for (size_t i = 0; i < trendPtsScreen_.size(); ++i) {
                float dx = std::abs(mx - trendPtsScreen_[i].x); if (dx < bd) { bd = dx; best = static_cast<int>(i); }
            }
            if (best != hoveredTrendIdx_) { hoveredTrendIdx_ = best; InvalidateRect(canvasHwnd_, nullptr, FALSE); }
            return;
        }
        int nc = -1;
        for (size_t i = 0; i < crumbSegs_.size(); ++i) {
            const auto& r = crumbSegs_[i].rect; if (mx >= r.left && mx <= r.right && my >= r.top && my <= r.bottom) { nc = static_cast<int>(i); break; }
        }
        int nh = HitTestMap(mx, my);
        if (nh != hoveredItemIdx_ || nc != hoveredCrumbIdx_) {
            hoveredItemIdx_ = nh; hoveredCrumbIdx_ = nc;
            if (nh >= 0 && static_cast<size_t>(nh) < layout_.items.size()) {
                const auto& it = layout_.items[nh];
                std::wstring line = it.label + L" · " + FormatBytes(it.bytes) + L" (" + FormatPercent(it.shareRatio) + L")";
                if (treemapDiffMode_) line += sysclean::i18n::Text(L" · 变化 ") + FormatSignedSize(it.deltaBytes);
                set(kIdMapInfo, line);
            } else if (nh < 0) UpdateTreemapControls();
        }
        InvalidateRect(canvasHwnd_, nullptr, FALSE);
    }

    void OnCanvasClick(float mx, float my, bool dbl) {
        if (growthView_) return;
        for (const auto& seg : crumbSegs_)
            if (mx >= seg.rect.left && mx <= seg.rect.right && my >= seg.rect.top && my <= seg.rect.bottom) { DrillTo(seg.nodeIdx); return; }
        int idx = HitTestMap(mx, my);
        if (idx < 0 || static_cast<size_t>(idx) >= layout_.items.size()) return;
        selectedItemIdx_ = idx; const auto& it = layout_.items[idx];
        selectedPath_ = it.fullPath; UpdateActionButtons();
        if (dbl && it.navigable && it.nodeIdx != kInvalidNode) { DrillTo(it.nodeIdx); return; }
        InvalidateRect(canvasHwnd_, nullptr, FALSE);
    }

    bool EnsureD2D() {
        if (!d2dFactory_ && FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &d2dFactory_))) return false;
        if (!dwFactory_) {
            if (FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory), reinterpret_cast<IUnknown**>(&dwFactory_)))) return false;
            const wchar_t* uiFont = sysclean::i18n::CurrentLanguage() == sysclean::i18n::Language::English
                                        ? L"Segoe UI"
                                        : L"Microsoft YaHei UI";
            auto mk = [&](float sz, DWRITE_FONT_WEIGHT w, DWRITE_TEXT_ALIGNMENT ha, IDWriteTextFormat** out) {
                dwFactory_->CreateTextFormat(uiFont, nullptr, w, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, sz, sysclean::i18n::LocaleName(), out);
                if (!*out) return;
                (*out)->SetTextAlignment(ha); (*out)->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER); (*out)->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
                DWRITE_TRIMMING tr{DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0}; IDWriteInlineObject* ell = nullptr;
                if (SUCCEEDED(dwFactory_->CreateEllipsisTrimmingSign(*out, &ell))) { (*out)->SetTrimming(&tr, ell); ell->Release(); }
            };
            mk(12.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_LEADING, &fmtBold_);
            mk(11.0f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_TEXT_ALIGNMENT_LEADING, &fmtSmall_);
            mk(13.0f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_TEXT_ALIGNMENT_CENTER, &fmtCenter_);
        }
        if (!rt_ && canvasHwnd_) {
            RECT rc{}; GetClientRect(canvasHwnd_, &rc);
            D2D1_RENDER_TARGET_PROPERTIES props = D2D1::RenderTargetProperties();
            props.dpiX = props.dpiY = static_cast<float>(dpi);
            auto sz = D2D1::SizeU(std::max(1L, rc.right - rc.left), std::max(1L, rc.bottom - rc.top));
            if (FAILED(d2dFactory_->CreateHwndRenderTarget(props, D2D1::HwndRenderTargetProperties(canvasHwnd_, sz), &rt_)) || !rt_) {
                SafeRelease(brush_); SafeRelease(rt_); return false;
            }
            if (FAILED(rt_->CreateSolidColorBrush(D2D1::ColorF(1, 1, 1), &brush_)) || !brush_) {
                SafeRelease(brush_); SafeRelease(rt_); return false;
            }
        }
        if (!rt_ || !brush_ || !fmtSmall_ || !fmtBold_ || !fmtCenter_) {
            SafeRelease(brush_); SafeRelease(rt_); return false;
        }
        return true;
    }

    void ReleaseD2D() { SafeRelease(brush_); SafeRelease(rt_); SafeRelease(fmtBold_); SafeRelease(fmtSmall_); SafeRelease(fmtCenter_); SafeRelease(dwFactory_); SafeRelease(d2dFactory_); }
    void DrawStr(const std::wstring& s, const D2D1_RECT_F& r, IDWriteTextFormat* f, const D2D1_COLOR_F& c) { if (!s.empty()) { brush_->SetColor(c); rt_->DrawTextW(s.c_str(), static_cast<UINT32>(s.size()), f, r, brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP); } }
    void DrawTipBox(float tx, float ty, float tw, float th, const std::wstring& l1, const std::wstring& l2) {
        brush_->SetColor(Hex(dark ? 0x0F172A : 0x1E293B, 0.94f).ToD2D());
        rt_->FillRoundedRectangle(D2D1::RoundedRect({tx, ty, tx + tw, ty + th}, 6, 6), brush_);
        brush_->SetColor(pal_.accent.ToD2D());
        rt_->DrawRoundedRectangle(D2D1::RoundedRect({tx, ty, tx + tw, ty + th}, 6, 6), brush_, 1.0f);
        if (l2.empty()) DrawStr(l1, {tx + 8, ty, tx + tw - 8, ty + th}, fmtSmall_, {1, 1, 1, 1});
        else { DrawStr(l1, {tx + 8, ty + 4, tx + tw - 8, ty + 22}, fmtBold_, {1, 1, 1, 1}); DrawStr(l2, {tx + 8, ty + 23, tx + tw - 8, ty + 41}, fmtSmall_, Hex(0xCBD5E1).ToD2D()); }
    }

    void PaintCanvas() {
        if (!EnsureD2D()) return;
        rt_->BeginDraw(); rt_->Clear(pal_.cardBg.ToD2D());
        if (growthView_) PaintTrend(); else PaintTreemap();
        RECT parent{}; GetClientRect(hwnd, &parent);
        if (!growthView_ && MulDiv(parent.right - parent.left, 96, dpi) - 24 >= 1080) {
            RECT canvas{}; GetClientRect(canvasHwnd_, &canvas); float x = canvas.right * 96.0f / dpi;
            float y = canvas.bottom * 48.0f / dpi; brush_->SetColor(pal_.border.ToD2D());
            rt_->DrawLine({x - 4, y - 18}, {x - 4, y + 18}, brush_, 2.0f);
        }
        if (rt_->EndDraw() == D2DERR_RECREATE_TARGET) { SafeRelease(brush_); SafeRelease(rt_); InvalidateRect(canvasHwnd_, nullptr, FALSE); }
    }

    void PaintTreemap() {
        D2D1_RECT_F mapRc{}; float cw = 0, ch = 0; CanvasPlotRect(mapRc, cw, ch);
        crumbSegs_.clear();
        brush_->SetColor(pal_.headerBg.ToD2D()); rt_->FillRectangle(D2D1::RectF(0, 0, cw, kBreadcrumbH), brush_);
        brush_->SetColor(pal_.border.ToD2D()); rt_->DrawLine({0, kBreadcrumbH}, {cw, kBreadcrumbH}, brush_, 1.0f);
        float bx = 8.0f;
        for (size_t i = 0; i < layout_.breadcrumbs.size() && bx < cw - 20.0f; ++i) {
            uint32_t ni = layout_.breadcrumbs[i];
            std::wstring seg = (treemapDiffMode_ && growthReport_.valid) ? NodeLabelForDiff(growthReport_.diff, ni) : NodeLabelForSnap(currentSnap_, ni);
            if (seg.size() > 26) seg = seg.substr(0, 23) + L"...";
            float w = std::min(cw - bx - 10.0f, std::max(36.0f, static_cast<float>(seg.size()) * 7.5f + 12.0f));
            D2D1_RECT_F sr{bx, 3.0f, bx + w, kBreadcrumbH - 3.0f};
            if (static_cast<int>(i) == hoveredCrumbIdx_) { brush_->SetColor(pal_.accentSoft.ToD2D()); rt_->FillRoundedRectangle(D2D1::RoundedRect(sr, 4, 4), brush_); }
            DrawStr(seg, sr, fmtSmall_, (i + 1 == layout_.breadcrumbs.size()) ? pal_.textPrimary.ToD2D() : pal_.accent.ToD2D());
            crumbSegs_.push_back({ni, seg, sr}); bx += w + 2.0f;
            if (i + 1 < layout_.breadcrumbs.size() && bx < cw - 20.0f) { DrawStr(L"›", {bx, 3, bx + 10, kBreadcrumbH - 3}, fmtSmall_, pal_.textMuted.ToD2D()); bx += 12.0f; }
        }
        if (!hasCurrentSnap_ || layout_.items.empty()) {
            fmtCenter_->SetWordWrapping(DWRITE_WORD_WRAPPING_WRAP);
            DrawStr(hasCurrentSnap_ ? sysclean::i18n::Text(L"该目录为空或没有可显示的数据。") : EmptySnapshotHint(root_),
                    {24, mapRc.top + 20, cw - 24, mapRc.bottom - 20}, fmtCenter_, pal_.textSecondary.ToD2D());
            fmtCenter_->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
        } else {
            float sx = (mapRc.right - mapRc.left) / std::max(1.0f, layout_.width), sy = (mapRc.bottom - mapRc.top) / std::max(1.0f, layout_.height);
            for (size_t i = 0; i < layout_.items.size(); ++i) {
                const auto& it = layout_.items[i];
                D2D1_RECT_F r{mapRc.left + it.rect.x * sx + 1, mapRc.top + it.rect.y * sy + 1,
                              mapRc.left + (it.rect.x + it.rect.w) * sx - 1, mapRc.top + (it.rect.y + it.rect.h) * sy - 1};
                if (r.right <= r.left || r.bottom <= r.top) continue;
                const D2D1_COLOR_F fillCol = TreemapItemFill(it, treemapDiffMode_, dark);
                brush_->SetColor(fillCol); rt_->FillRectangle(r, brush_);
                bool sel = static_cast<int>(i) == selectedItemIdx_, hov = static_cast<int>(i) == hoveredItemIdx_;
                brush_->SetColor(sel ? Hex(0xFFFFFF).ToD2D() : (hov ? Hex(0xFDE047).ToD2D() : pal_.cardBg.ToD2D()));
                rt_->DrawRectangle(r, brush_, sel ? 2.5f : (hov ? 2.0f : 1.0f));
                if (r.right - r.left >= 50.0f && r.bottom - r.top >= 22.0f) {
                    const float lum = 0.2126f * fillCol.r + 0.7152f * fillCol.g + 0.0722f * fillCol.b;
                    const D2D1_COLOR_F fgCol = (lum > 0.45f) ? Hex(0x0F172A).ToD2D(0.96f) : Hex(0xF8FAFC).ToD2D(0.96f);
                    const D2D1_COLOR_F subCol = (lum > 0.45f) ? Hex(0x1E293B).ToD2D(0.88f) : Hex(0xE2E8F0).ToD2D(0.88f);
                    DrawStr(it.label, {r.left + 5, r.top + 3, r.right - 5, r.top + 20}, fmtBold_, fgCol);
                    if (r.bottom - r.top >= 40.0f) {
                        std::wstring sub = (treemapDiffMode_ && it.deltaBytes != 0)
                            ? (FormatSignedSize(it.deltaBytes) + L" (" + FormatBytes(it.bytes) + L")")
                            : (FormatBytes(it.bytes) + L" · " + FormatPercent(it.shareRatio));
                        DrawStr(sub, {r.left + 5, r.top + 21, r.right - 5, r.top + 37}, fmtSmall_, subCol);
                    }
                }
            }
        }
        float ly = mapRc.bottom;
        brush_->SetColor(pal_.headerBg.ToD2D()); rt_->FillRectangle({0, ly, cw, ch}, brush_);
        brush_->SetColor(pal_.border.ToD2D()); rt_->DrawLine({0, ly}, {cw, ly}, brush_, 1.0f);
        struct Legend { const wchar_t* name; D2D1_COLOR_F col; };
        std::vector<Legend> legs = treemapDiffMode_
            ? std::vector<Legend>{{sysclean::i18n::Text(L"新增"), Hex(dark ? 0xD97706 : 0xF59E0B).ToD2D()}, {sysclean::i18n::Text(L"增长"), Hex(dark ? 0xDC2626 : 0xEF4444).ToD2D()}, {sysclean::i18n::Text(L"缩减"), Hex(dark ? 0x059669 : 0x10B981).ToD2D()}, {sysclean::i18n::Text(L"移除"), Hex(dark ? 0x475569 : 0x64748B).ToD2D()}, {sysclean::i18n::Text(L"未变"), Hex(dark ? 0x334155 : 0x94A3B8).ToD2D()}}
            : std::vector<Legend>{{sysclean::i18n::Text(L"目录"), Hex(dark ? 0x2563EB : 0x3B82F6).ToD2D()}, {sysclean::i18n::Text(L"视频"), CategoryColor(VisualFileCategory::Video, dark)}, {sysclean::i18n::Text(L"镜像"), CategoryColor(VisualFileCategory::DiskImage, dark)}, {sysclean::i18n::Text(L"压缩包"), CategoryColor(VisualFileCategory::Archive, dark)}, {sysclean::i18n::Text(L"数据库"), CategoryColor(VisualFileCategory::Database, dark)}, {sysclean::i18n::Text(L"程序"), CategoryColor(VisualFileCategory::Executable, dark)}, {sysclean::i18n::Text(L"代码"), CategoryColor(VisualFileCategory::Code, dark)}, {sysclean::i18n::Text(L"日志"), CategoryColor(VisualFileCategory::Log, dark)}, {sysclean::i18n::Text(L"小文件/其他"), Hex(dark ? 0x475569 : 0x64748B).ToD2D()}};
        float lx = 10.0f, ry = ly + 6.0f;
        for (const auto& e : legs) {
            float ew = static_cast<float>(wcslen(e.name)) * 11.0f + 24.0f;
            if (lx + ew > cw - 8.0f) { lx = 10.0f; ry += 18.0f; }
            brush_->SetColor(e.col); rt_->FillRoundedRectangle(D2D1::RoundedRect({lx, ry + 3, lx + 11, ry + 14}, 2, 2), brush_);
            DrawStr(e.name, {lx + 15, ry, lx + ew, ry + 16}, fmtSmall_, pal_.textSecondary.ToD2D()); lx += ew + 6.0f;
        }
        if (hoveredItemIdx_ >= 0 && static_cast<size_t>(hoveredItemIdx_) < layout_.items.size()) {
            const auto& it = layout_.items[hoveredItemIdx_];
            std::wstring l1 = it.label + L"  [" + (it.kind == VisualItemKind::Directory ? sysclean::i18n::Text(L"目录") : FileCategoryLabel(it.fileCategory)) + L"]";
            std::wstring l2 = FormatBytes(it.bytes) + sysclean::i18n::Text(L" · 占比 ") + FormatPercent(it.shareRatio) + L" · " + FormatCount(it.fileCount) + sysclean::i18n::Text(L" 文件");
            if (treemapDiffMode_) l2 += L" · " + FormatSignedSize(it.deltaBytes);
            DrawTipBox(std::clamp(hoverX_ + 14.0f, 4.0f, std::max(4.0f, cw - 280.0f)),
                       std::clamp(hoverY_ + 14.0f, mapRc.top + 4.0f, std::max(mapRc.top + 4.0f, mapRc.bottom - 50.0f)), 276.0f, 46.0f, l1, l2);
        }
        brush_->SetColor(pal_.border.ToD2D()); rt_->DrawRectangle({0.5f, 0.5f, cw - 0.5f, ch - 0.5f}, brush_, 1.0f);
    }

    void PaintTrend() {
        RECT rc{}; GetClientRect(canvasHwnd_, &rc);
        float cw = std::max(10.0f, (rc.right - rc.left) * 96.0f / static_cast<float>(dpi));
        float ch = std::max(10.0f, (rc.bottom - rc.top) * 96.0f / static_cast<float>(dpi));
        trendPtsScreen_.clear();
        DrawStr(sysclean::i18n::Text(L"空间占用趋势（按实际快照日期）"), {12, 4, cw - 12, 24}, fmtBold_, pal_.textPrimary.ToD2D());
        if (trend_.points.size() < 2) {
            fmtCenter_->SetWordWrapping(DWRITE_WORD_WRAPPING_WRAP);
            DrawStr(metas_.empty() ? EmptySnapshotHint(root_) : sysclean::i18n::Text(L"至少需要 2 份快照才能绘制趋势曲线。"),
                    {20, 30, cw - 20, ch - 12}, fmtCenter_, pal_.textSecondary.ToD2D());
            fmtCenter_->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
            brush_->SetColor(pal_.border.ToD2D()); rt_->DrawRectangle({0.5f, 0.5f, cw - 0.5f, ch - 0.5f}, brush_, 1.0f);
            return;
        }
        const float padL = 74.0f, padR = 20.0f, padT = 32.0f, padB = 34.0f;
        float plotW = std::max(20.0f, cw - padL - padR), plotH = std::max(20.0f, ch - padT - padB);
        uint64_t minB = trend_.minBytes, maxB = trend_.maxBytes;
        if (maxB <= minB) { maxB += 100ULL * kVisualMiB; minB = minB > 100ULL * kVisualMiB ? minB - 100ULL * kVisualMiB : 0; }
        uint64_t span = maxB - minB; minB = minB > span / 10 ? minB - span / 10 : 0; maxB += span / 10;
        double range = static_cast<double>(std::max<uint64_t>(1, maxB - minB));
        for (int g = 0; g <= 2; ++g) {
            float gy = padT + plotH * g / 2.0f;
            brush_->SetColor(pal_.divider.ToD2D()); rt_->DrawLine({padL, gy}, {padL + plotW, gy}, brush_, 1.0f);
            DrawStr(FormatBytes(maxB - static_cast<uint64_t>(range * g / 2.0)), {6, gy - 9, padL - 6, gy + 9}, fmtSmall_, pal_.textMuted.ToD2D());
        }
        const size_t n = trend_.points.size(), step = n <= 6 ? 1 : n / 5;
        for (size_t i = 0; i < n; ++i) {
            const uint64_t firstTs = trend_.points.front().timestampUnix, lastTs = trend_.points.back().timestampUnix;
            float fx = lastTs > firstTs ? static_cast<float>(static_cast<double>(trend_.points[i].timestampUnix - firstTs) / static_cast<double>(lastTs - firstTs)) : 0.5f;
            float fy = static_cast<float>(static_cast<double>(maxB - trend_.points[i].totalBytes) / range);
            trendPtsScreen_.push_back({padL + fx * plotW, padT + std::clamp(fy, 0.0f, 1.0f) * plotH});
        }
        brush_->SetColor(pal_.accent.ToD2D());
        for (size_t i = 1; i < n; ++i) rt_->DrawLine(trendPtsScreen_[i - 1], trendPtsScreen_[i], brush_, 2.2f);
        for (size_t i = 0; i < n; ++i) {
            bool hov = static_cast<int>(i) == hoveredTrendIdx_;
            brush_->SetColor(hov ? Hex(0xFBBF24).ToD2D() : pal_.accent.ToD2D());
            rt_->FillEllipse({trendPtsScreen_[i], hov ? 5.5f : 3.8f, hov ? 5.5f : 3.8f}, brush_);
            if (i == 0 || i + 1 == n || i % step == 0) {
                const auto& d = trend_.points[i].shortDateText.empty() ? trend_.points[i].dateText : trend_.points[i].shortDateText;
                float tx = std::clamp(trendPtsScreen_[i].x - 24.0f, 4.0f, cw - 52.0f);
                DrawStr(d, {tx, padT + plotH + 6, tx + 52, padT + plotH + 24}, fmtSmall_, pal_.textMuted.ToD2D());
            }
        }
        if (hoveredTrendIdx_ >= 0 && static_cast<size_t>(hoveredTrendIdx_) < n) {
            const auto& tp = trend_.points[hoveredTrendIdx_];
            std::wstring tip = tp.dateText + L" · " + FormatBytes(tp.totalBytes) + sysclean::i18n::Text(L" · 较上次 ") + FormatSignedSize(tp.deltaFromPrevBytes);
            DrawTipBox(std::clamp(trendPtsScreen_[hoveredTrendIdx_].x - 135.0f, 6.0f, std::max(6.0f, cw - 276.0f)),
                       std::max(padT, trendPtsScreen_[hoveredTrendIdx_].y - 34.0f), 270.0f, 26.0f, tip, L"");
        }
        brush_->SetColor(pal_.border.ToD2D()); rt_->DrawRectangle({0.5f, 0.5f, cw - 0.5f, ch - 0.5f}, brush_, 1.0f);
    }

    std::wstring root_, selectedPath_, attributionFilter_, initialBaselinePath_;
    bool detailLarge_ = false, thresholdsExpanded_ = false, draggingSplitter_ = false;
    bool clearingAttrSelection_ = false, treemapStale_ = false;
    float splitRatio_ = 0.64f;
    bool growthView_ = false, smoke_ = false, initialized_ = false, pendingRelayout_ = false, treemapDiffMode_ = false, trackingLeave_ = false;
    bool hasCurrentSnap_ = false, hasBaselineSnap_ = false;
    Palette pal_{};
    HWND canvasHwnd_{};
    ID2D1Factory* d2dFactory_{}; IDWriteFactory* dwFactory_{}; ID2D1HwndRenderTarget* rt_{};
    ID2D1SolidColorBrush* brush_{}; IDWriteTextFormat* fmtBold_{}; IDWriteTextFormat* fmtSmall_{}; IDWriteTextFormat* fmtCenter_{};
    std::vector<SnapshotMeta> metas_; std::vector<SpaceSnapshot> smokeSnaps_;
    SpaceTrend trend_; SpaceSnapshot currentSnap_, baselineSnap_;
    BaselineMode baselineMode_ = BaselineMode::Prior; BaselineSelection baselineSel_;
    GrowthThresholds thresholds_; GrowthReport growthReport_;
    TreemapLayout layout_; SubtreeFileStats stats_; std::vector<GrowthHotspot> displayedHotspots_;
    int hotspotFilter_ = 0, selectedItemIdx_ = -1, hoveredItemIdx_ = -1, hoveredCrumbIdx_ = -1, hoveredTrendIdx_ = -1;
    uint32_t snapNodeIdx_ = 0, diffNodeIdx_ = 0, highlightDiffNodeIdx_ = kInvalidNode;
    float hoverX_ = 0.0f, hoverY_ = 0.0f;
    std::vector<BreadcrumbSeg> crumbSegs_; std::vector<D2D1_POINT_2F> trendPtsScreen_;
