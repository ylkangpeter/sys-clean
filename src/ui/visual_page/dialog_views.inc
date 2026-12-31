public:
    VisualDialog(const std::wstring& root, bool initialGrowth, bool smokeMode, const std::wstring& baselinePath)
        : root_(root.empty() ? L"" : NormalizeSnapshotRootPath(root)), initialBaselinePath_(baselinePath), growthView_(initialGrowth), smoke_(smokeMode) { if (!baselinePath.empty()) baselineMode_ = BaselineMode::Custom; }
    ~VisualDialog() override { ReleaseD2D(); }

    void init() override {
        pal_ = dark ? MakeDarkPalette() : MakeLightPalette(); EnsureCanvasClass();
        button(kIdTabTreemap, sysclean::i18n::Text(L"矩形图"), 12, 10, 96, 30); button(kIdTabGrowth, sysclean::i18n::Text(L"异常增长"), 114, 10, 96, 30);
        label(kIdRootLabel, sysclean::i18n::Text(L"根目录：") + (root_.empty() ? sysclean::i18n::Text(L"（未指定）") : root_), 224, 15, 680, 22);
        button(kIdRefresh, sysclean::i18n::Text(L"刷新快照"), 928, 10, 98, 30); button(kIdOpenDir, sysclean::i18n::Text(L"打开所在目录"), 1034, 10, 118, 30);
        label(kIdStatus, sysclean::i18n::Text(L"正在初始化..."), 14, 46, 1138, 22);
        button(kIdUp, sysclean::i18n::Text(L"上一级"), 12, 74, 74, 28); button(kIdRootBtn, sysclean::i18n::Text(L"根目录"), 92, 74, 74, 28); button(kIdToggleDiff, sysclean::i18n::Text(L"差异视图"), 172, 74, 88, 28);
        label(kIdMapInfo, sysclean::i18n::Text(L"悬停查看详情，单击选中，双击目录可下钻。"), 268, 79, 440, 22);
        button(kIdDetailTypes, sysclean::i18n::Text(L"类型分布"), 730, 74, 110, 28); button(kIdDetailLarge, sysclean::i18n::Text(L"Top 100 大文件"), 846, 74, 150, 28);
        label(kIdTypesHdr, sysclean::i18n::Text(L"文件类型分布（含未知/小文件）"), 730, 104, 420, 22);
        list(kIdTypesList, 730, 104, 422, 220, {{sysclean::i18n::Text(L"类型"), 132}, {sysclean::i18n::Text(L"大小"), 92}, {sysclean::i18n::Text(L"占比"), 64}, {sysclean::i18n::Text(L"文件数"), 86}}, false, true, 0);
        RightAlignCols(ctl(kIdTypesList), {1, 2, 3});
        label(kIdLargeHdr, sysclean::i18n::Text(L"Top 100 大文件"), 730, 332, 420, 22);
        list(kIdLargeList, 730, 356, 422, 330, {{sysclean::i18n::Text(L"名称"), 116}, {sysclean::i18n::Text(L"类型"), 56}, {sysclean::i18n::Text(L"大小"), 72}, {sysclean::i18n::Text(L"占比"), 52}, {sysclean::i18n::Text(L"路径"), 126}}, false, true, 4);
        RightAlignCols(ctl(kIdLargeList), {2, 3});
        label(kIdBaseLbl, sysclean::i18n::Text(L"对比基线："), 12, 79, 70, 22);
        HWND cbMode = add(kIdBaseMode, L"COMBOBOX", L"", 84, 75, 108, 180, WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL);
        for (int i = 0; i < 4; ++i) SendMessageW(cbMode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(BaselineModeLabel(static_cast<BaselineMode>(i))));
        SendMessageW(cbMode, CB_SETCURSEL, static_cast<WPARAM>(baselineMode_), 0);
        add(kIdCustomSnap, L"COMBOBOX", L"", 200, 75, 300, 220, WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL);
        button(kIdJumpTreemap, sysclean::i18n::Text(L"跳转矩形图"), 512, 74, 108, 28);
        button(kIdAdvancedThresholds, sysclean::i18n::Text(L"高级阈值"), 12, 109, 138, 28);
        label(kIdThresholdSummary, L"", 300, 110, 450, 24);
        label(kIdThrAbsLbl, sysclean::i18n::Text(L"绝对(MiB)"), 12, 113, 66, 22); edit(kIdThrAbs, L"1024", 80, 110, 68, 25);
        label(kIdThrRelLbl, sysclean::i18n::Text(L"相对最小(MiB)"), 158, 113, 92, 22); edit(kIdThrRelMin, L"256", 252, 110, 66, 25);
        label(kIdThrPctLbl, sysclean::i18n::Text(L"相对(%)"), 328, 113, 52, 22); edit(kIdThrRelPct, L"50", 382, 110, 52, 25);
        SendMessageW(add(kIdThrAdded, L"BUTTON", sysclean::i18n::Text(L"新增按相对阈值"), 446, 111, 134, 24, WS_TABSTOP | BS_AUTOCHECKBOX), BM_SETCHECK, BST_CHECKED, 0);
        button(kIdApplyThr, sysclean::i18n::Text(L"应用阈值"), 588, 109, 86, 26);
        HWND cbFilt = add(kIdFilter, L"COMBOBOX", L"", 684, 109, 128, 160, WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL);
        for (const wchar_t* s : {sysclean::i18n::Text(L"全部异动"), sysclean::i18n::Text(L"增长热点"), sysclean::i18n::Text(L"缩减热点"), sysclean::i18n::Text(L"仅新增/移除")}) SendMessageW(cbFilt, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(s));
        SendMessageW(cbFilt, CB_SETCURSEL, 0, 0);
        label(kIdGrowthSummary, L"", 12, 142, 1140, 22); label(kIdAttrHdr, sysclean::i18n::Text(L"归因来源汇总（净变化带符号）"), 730, 168, 422, 22);
        button(kIdClearSource, sysclean::i18n::Text(L"清除来源筛选"), 1000, 164, 150, 26);
        list(kIdAttrList, 730, 198, 422, 172, {{sysclean::i18n::Text(L"来源"), 96}, {sysclean::i18n::Text(L"净变化"), 76}, {sysclean::i18n::Text(L"增长"), 70}, {sysclean::i18n::Text(L"缩减"), 70}, {sysclean::i18n::Text(L"项数"), 48}}, false, true, 0);
        RightAlignCols(ctl(kIdAttrList), {1, 2, 3, 4});
        list(kIdHotspotList, 12, 380, 1140, 306, {{sysclean::i18n::Text(L"状态"), 58}, {sysclean::i18n::Text(L"来源"), 118}, {sysclean::i18n::Text(L"变化"), 104}, {sysclean::i18n::Text(L"当前大小"), 96}, {sysclean::i18n::Text(L"原大小"), 96}, {sysclean::i18n::Text(L"幅度"), 68}, {sysclean::i18n::Text(L"路径"), 260}}, false, true, 6);
        RightAlignCols(ctl(kIdHotspotList), {2, 3, 4, 5});
        canvasHwnd_ = CreateWindowExW(0, kCanvasClass, L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS, 0, 0, 100, 100, hwnd,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdCanvas)), GetModuleHandleW(nullptr), this);
        initialized_ = true; LayoutControls(); ApplyViewVisibility();
        if (smoke_) LoadSmokeData(); else StartLoadSnapshots();
    }

    void command(int id, int code) override {
        if (id == kIdTabTreemap) { SwitchView(false); return; }
        if (id == kIdTabGrowth) { SwitchView(true); return; }
        if (id == kIdAdvancedThresholds) { thresholdsExpanded_ = !thresholdsExpanded_; ApplyViewVisibility(); return; }
        if (id == kIdClearSource) { ClearAttributionFilter(true); return; }
        if (id == kIdDetailTypes || id == kIdDetailLarge) { detailLarge_ = id == kIdDetailLarge; ApplyViewVisibility(); return; }
        if (id == kIdRefresh) { if (smoke_) set(kIdStatus, sysclean::i18n::Text(L"冒烟模式使用合成数据，跳过磁盘刷新。")); else StartLoadSnapshots(); return; }
        if (id == kIdOpenDir) { OpenPathInExplorer(selectedPath_); return; }
        if (id == kIdUp) { DrillUp(); return; }
        if (id == kIdRootBtn) { DrillTo(0); return; }
        if (id == kIdToggleDiff && growthReport_.valid) {
            treemapDiffMode_ = !treemapDiffMode_; selectedItemIdx_ = hoveredItemIdx_ = -1;
            if (treemapDiffMode_) diffNodeIdx_ = 0; else snapNodeIdx_ = 0;
            UpdateTreemapControls(); StartRelayoutTreemap(); return;
        }
        if (id == kIdJumpTreemap) { JumpSelectedHotspotToTreemap(); return; }
        if (id == kIdApplyThr) { ApplyThresholdsAndAnalyze(); return; }
        if (id == kIdBaseMode && code == CBN_SELCHANGE) {
            baselineMode_ = static_cast<BaselineMode>(std::clamp(static_cast<int>(SendMessageW(ctl(kIdBaseMode), CB_GETCURSEL, 0, 0)), 0, 3));
            ApplyThresholdsAndAnalyze(); return;
        }
        if (id == kIdCustomSnap && code == CBN_SELCHANGE) {
            if (baselineMode_ != BaselineMode::Custom) { baselineMode_ = BaselineMode::Custom; SendMessageW(ctl(kIdBaseMode), CB_SETCURSEL, 3, 0); }
            ApplyThresholdsAndAnalyze(); return;
        }
        if (id == kIdFilter && code == CBN_SELCHANGE) {
            hotspotFilter_ = static_cast<int>(SendMessageW(ctl(kIdFilter), CB_GETCURSEL, 0, 0));
            ClearAttributionFilter(true);
        }
    }

    void notify(NMHDR* nm) override {
        if (!nm) return;
        if (nm->code == LVN_ITEMCHANGED) {
            auto* lvn = reinterpret_cast<NMLISTVIEW*>(nm);
            if ((lvn->uOldState & LVIS_SELECTED) && !(lvn->uNewState & LVIS_SELECTED) &&
                (nm->idFrom == kIdHotspotList || nm->idFrom == kIdLargeList)) {
                selectedPath_.clear();
                UpdateActionButtons();
            }
            if (!(lvn->uNewState & LVIS_SELECTED) || lvn->iItem < 0) return;
            if (nm->idFrom == kIdAttrList && static_cast<size_t>(lvn->iItem) < growthReport_.attributionTotals.size()) {
                if (clearingAttrSelection_) return;
                attributionFilter_ = growthReport_.attributionTotals[lvn->iItem].label; set(kIdAttrHdr, sysclean::i18n::Text(L"来源: ") + attributionFilter_); PopulateHotspotList();
            } else if (nm->idFrom == kIdLargeList && static_cast<size_t>(lvn->iItem) < stats_.topLargeFiles.size()) {
                selectedPath_ = stats_.topLargeFiles[lvn->iItem].fullPath; UpdateActionButtons();
            } else if (nm->idFrom == kIdHotspotList && static_cast<size_t>(lvn->iItem) < displayedHotspots_.size()) {
                selectedPath_ = displayedHotspots_[lvn->iItem].fullPath; UpdateActionButtons();
            }
        } else if (nm->code == NM_DBLCLK) {
            if (nm->idFrom == kIdHotspotList) JumpSelectedHotspotToTreemap();
            else if (nm->idFrom == kIdLargeList) {
                int s = selected(kIdLargeList);
                if (s >= 0 && static_cast<size_t>(s) < stats_.topLargeFiles.size()) OpenPathInExplorer(stats_.topLargeFiles[s].fullPath);
            }
        }
    }

    bool layoutControls() override {
        if (initialized_) {
            LayoutControls();
            return true;
        }
        return false;
    }

    bool message(UINT msg, WPARAM, LPARAM lp, LRESULT& res) override {
        if (msg == WM_GETMINMAXINFO) {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
            mmi->ptMinTrackSize.x = px(900); mmi->ptMinTrackSize.y = px(560); res = 0; return true;
        }
        return false;
    }

private:
    static void EnsureCanvasClass() {
        static ATOM atom = 0; if (atom) return;
        WNDCLASSEXW wc{}; wc.cbSize=sizeof(wc); wc.style = CS_DBLCLKS; wc.lpfnWndProc = CanvasProc;
        wc.hInstance = GetModuleHandleW(nullptr); wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.lpszClassName = kCanvasClass; atom = RegisterClassExW(&wc);
    }

    static LRESULT CALLBACK CanvasProc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
        auto* self = (m == WM_NCCREATE)
            ? static_cast<VisualDialog*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams)
            : reinterpret_cast<VisualDialog*>(GetWindowLongPtrW(h, GWLP_USERDATA));
        if (m == WM_NCCREATE) SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        if (!self) return DefWindowProcW(h, m, wp, lp);
        if (m == WM_PAINT) { PAINTSTRUCT ps{}; BeginPaint(h, &ps); self->PaintCanvas(); EndPaint(h, &ps); return 0; }
        if (m == WM_ERASEBKGND) return 1;
        if (m == WM_SIZE && self->rt_) {
            RECT rc{}; GetClientRect(h, &rc);
            self->rt_->Resize(D2D1::SizeU(std::max(1L, rc.right - rc.left), std::max(1L, rc.bottom - rc.top)));
            InvalidateRect(h, nullptr, FALSE);
            if (self->initialized_ && !self->growthView_ && !self->draggingSplitter_ && self->hasCurrentSnap_) self->StartRelayoutTreemap();
            return 0;
        }
        if (m == WM_MOUSEMOVE && self->draggingSplitter_) {
            POINT pt{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)}; ClientToScreen(h, &pt); ScreenToClient(self->hwnd, &pt);
            RECT parent{}; GetClientRect(self->hwnd, &parent);
            int width = MulDiv(parent.right - parent.left, 96, self->dpi) - 24;
            if (width >= 1080) { int left = std::clamp(MulDiv(pt.x, 96, self->dpi) - 12, 300, width - 370); self->splitRatio_ = static_cast<float>(left) / static_cast<float>(width); self->LayoutControls(); }
            SetCursor(LoadCursorW(nullptr, IDC_SIZEWE)); return 0;
        }
        if (m == WM_LBUTTONUP && self->draggingSplitter_) {
            self->draggingSplitter_ = false; ReleaseCapture(); self->StartRelayoutTreemap(); return 0;
        }
        if (m == WM_CAPTURECHANGED && self->draggingSplitter_) { self->draggingSplitter_ = false; self->StartRelayoutTreemap(); return 0; }
        if (m == WM_MOUSEMOVE) {
            RECT canvas{}; GetClientRect(h, &canvas); RECT parent{}; GetClientRect(self->hwnd, &parent);
            if (!self->growthView_ && MulDiv(parent.right - parent.left, 96, self->dpi) - 24 >= 1080 && GET_X_LPARAM(lp) >= canvas.right - self->px(10)) { SetCursor(LoadCursorW(nullptr, IDC_SIZEWE)); return 0; }
            if (!self->trackingLeave_) { TRACKMOUSEEVENT tme{sizeof(tme), TME_LEAVE, h, 0}; TrackMouseEvent(&tme); self->trackingLeave_ = true; }
            self->OnCanvasMove(GET_X_LPARAM(lp) * 96.0f / static_cast<float>(self->dpi), GET_Y_LPARAM(lp) * 96.0f / static_cast<float>(self->dpi));
            return 0;
        }
        if (m == WM_MOUSELEAVE) {
            self->trackingLeave_ = false; self->hoveredItemIdx_ = self->hoveredCrumbIdx_ = self->hoveredTrendIdx_ = -1;
            InvalidateRect(h, nullptr, FALSE); return 0;
        }
        if (m == WM_LBUTTONDOWN || m == WM_LBUTTONDBLCLK) {
            RECT canvas{}; GetClientRect(h, &canvas); RECT parent{}; GetClientRect(self->hwnd, &parent);
            if (m == WM_LBUTTONDOWN && !self->growthView_ && MulDiv(parent.right - parent.left, 96, self->dpi) - 24 >= 1080 && GET_X_LPARAM(lp) >= canvas.right - self->px(10)) { self->draggingSplitter_ = true; SetCapture(h); return 0; }
            self->OnCanvasClick(GET_X_LPARAM(lp) * 96.0f / static_cast<float>(self->dpi),
                                GET_Y_LPARAM(lp) * 96.0f / static_cast<float>(self->dpi), m == WM_LBUTTONDBLCLK);
            return 0;
        }
        return DefWindowProcW(h, m, wp, lp);
    }

    void MoveCtl(int id, int x, int y, int w, int h) { if (HWND c = ctl(id)) MoveWindow(c, px(x), px(y), px(std::max(1, w)), px(std::max(1, h)), TRUE); }
    void LayoutControls() {
        RECT rc{}; GetClientRect(hwnd, &rc);
        int W = MulDiv(rc.right - rc.left, 96, dpi), H = MulDiv(rc.bottom - rc.top, 96, dpi);
        int pad = 12, innerW = std::max(400, W - pad * 2);
        MoveCtl(kIdTabTreemap, pad, 10, 96, 30); MoveCtl(kIdTabGrowth, pad + 102, 10, 96, 30);
        MoveCtl(kIdOpenDir, W - pad - 118, 10, 118, 30); MoveCtl(kIdRefresh, W - pad - 224, 10, 98, 30);
        MoveCtl(kIdRootLabel, pad + 212, 15, innerW - 446, 22); MoveCtl(kIdStatus, pad, 46, innerW, 20);
        int rightW = std::clamp(innerW * 36 / 100, 320, 460), leftW = innerW - rightW - 10, rightX = pad + leftW + 10;
        if (!growthView_) {
            MoveCtl(kIdUp, pad, 74, 74, 28); MoveCtl(kIdRootBtn, pad + 80, 74, 74, 28);
            MoveCtl(kIdToggleDiff, pad + 160, 74, 88, 28);
            const bool stacked = innerW < 1080;
            int mapW = stacked ? innerW : std::clamp(static_cast<int>(innerW * splitRatio_), 300, innerW - 370);
            int panelX = stacked ? pad : pad + mapW + 10, panelW = stacked ? innerW : innerW - mapW - 10;
            MoveCtl(kIdMapInfo, pad + 256, 79, std::max(1, mapW - 256), 22);
            int mapH = stacked ? std::max(120, (H - 160) / 2) : std::max(120, H - 120);
            int panelY = stacked ? 116 + mapH : 74;
            if (canvasHwnd_) MoveWindow(canvasHwnd_, px(pad), px(108), px(mapW), px(mapH), TRUE);
            MoveCtl(kIdDetailTypes, panelX, panelY, 110, 28); MoveCtl(kIdDetailLarge, panelX + 116, panelY, 150, 28);
            MoveCtl(kIdTypesHdr, panelX, panelY + 34, panelW, 22); MoveCtl(kIdLargeHdr, panelX, panelY + 34, panelW, 22);
            int listY = panelY + 58, listH = std::max(80, H - 12 - listY);
            MoveCtl(kIdTypesList, panelX, listY, panelW, listH); MoveCtl(kIdLargeList, panelX, listY, panelW, listH);
        } else {
            int cbW = std::min(380, std::max(160, innerW - 320));
            MoveCtl(kIdBaseLbl, pad, 79, 70, 22); MoveCtl(kIdBaseMode, pad + 72, 75, 108, 180);
            MoveCtl(kIdCustomSnap, pad + 188, 75, cbW, 220); MoveCtl(kIdJumpTreemap, pad + 196 + cbW, 74, 110, 28);
            MoveCtl(kIdAdvancedThresholds, pad, 109, 138, 28); MoveCtl(kIdFilter, pad + 146, 109, 128, 160); MoveCtl(kIdThresholdSummary, pad + 284, 111, std::max(100, innerW - 284), 22);
            int extra = thresholdsExpanded_ ? 36 : 0;
            MoveCtl(kIdThrAbsLbl, pad, 149, 66, 22); MoveCtl(kIdThrAbs, pad + 68, 146, 68, 25);
            MoveCtl(kIdThrRelLbl, pad + 146, 149, 92, 22); MoveCtl(kIdThrRelMin, pad + 240, 146, 66, 25);
            MoveCtl(kIdThrPctLbl, pad + 316, 149, 52, 22); MoveCtl(kIdThrRelPct, pad + 370, 146, 52, 25);
            MoveCtl(kIdThrAdded, pad + 434, 147, 134, 24); MoveCtl(kIdApplyThr, pad + 576, 145, 86, 26);
            MoveCtl(kIdGrowthSummary, pad, 142 + extra, innerW, 22);
            int chartY = 168 + extra;
            int upperH = std::clamp((H - chartY - 22) * 42 / 100, 140, 240), listY = chartY + upperH + 10;
            if (canvasHwnd_) MoveWindow(canvasHwnd_, px(pad), px(chartY), px(leftW), px(upperH), TRUE);
            MoveCtl(kIdAttrHdr, rightX, chartY + 4, std::max(80, rightW - 148), 22);
            MoveCtl(kIdClearSource, rightX + rightW - 138, chartY, 138, 26);
            MoveCtl(kIdAttrList, rightX, chartY + 30, rightW, std::max(80, upperH - 30));
            MoveCtl(kIdHotspotList, pad, listY, innerW, std::max(120, H - 12 - listY));
        }
        if (canvasHwnd_) InvalidateRect(canvasHwnd_, nullptr, FALSE);
        fitListColumns(ctl(kIdTypesList));
        fitListColumns(ctl(kIdLargeList));
        fitListColumns(ctl(kIdAttrList));
        fitListColumns(ctl(kIdHotspotList));
    }

    void ApplyViewVisibility() {
        auto show = [&](int id, bool v) { if (HWND c = ctl(id)) ShowWindow(c, v ? SW_SHOW : SW_HIDE); };
        for (int id : {kIdUp, kIdRootBtn, kIdToggleDiff, kIdMapInfo, kIdDetailTypes, kIdDetailLarge}) show(id, !growthView_);
        for (int id : {kIdTypesHdr, kIdTypesList}) show(id, !growthView_ && !detailLarge_);
        for (int id : {kIdLargeHdr, kIdLargeList}) show(id, !growthView_ && detailLarge_);
        highlight(kIdDetailTypes, !detailLarge_); highlight(kIdDetailLarge, detailLarge_);
        for (int id : {kIdBaseLbl, kIdBaseMode, kIdCustomSnap, kIdJumpTreemap, kIdAdvancedThresholds, kIdFilter, kIdThresholdSummary, kIdGrowthSummary, kIdAttrHdr, kIdAttrList, kIdClearSource, kIdHotspotList}) show(id, growthView_);
        for (int id : {kIdThrAbsLbl, kIdThrAbs, kIdThrRelLbl, kIdThrRelMin, kIdThrPctLbl, kIdThrRelPct, kIdThrAdded, kIdApplyThr}) show(id, growthView_ && thresholdsExpanded_);
        highlight(kIdAdvancedThresholds, thresholdsExpanded_);
        wchar_t thresholdValues[96]{};
        swprintf(thresholdValues, 96, L"%.2f MiB / %.2f MiB / %.2f%%", static_cast<double>(thresholds_.absoluteBytes) / kVisualMiB, static_cast<double>(thresholds_.relativeMinBytes) / kVisualMiB, thresholds_.relativePercent);
        set(kIdThresholdSummary, std::wstring(sysclean::i18n::Text(L"已应用：")) + thresholdValues + L" · " + sysclean::i18n::Text(thresholds_.includeAddedAsRelative ? L"计入新增项" : L"不计入新增项"));
        highlight(kIdTabTreemap, !growthView_);
        highlight(kIdTabGrowth, growthView_);
        UpdateActionButtons(); LayoutControls();
    }
    void ClearAttributionFilter(bool repopulateHotspots) {
        attributionFilter_.clear();
        set(kIdAttrHdr, sysclean::i18n::Text(L"归因来源汇总（净变化带符号）"));
        if (HWND lv = ctl(kIdAttrList)) {
            clearingAttrSelection_ = true;
            ListView_SetItemState(lv, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
            clearingAttrSelection_ = false;
        }
        if (repopulateHotspots) PopulateHotspotList();
    }

    void SwitchView(bool toGrowth, bool autoRelayout = true) {
        if (growthView_ == toGrowth) return;
        selectedPath_.clear();
        growthView_ = toGrowth; hoveredItemIdx_ = hoveredCrumbIdx_ = hoveredTrendIdx_ = -1;
        ApplyViewVisibility();
        if (autoRelayout && !growthView_ && hasCurrentSnap_ && (layout_.items.empty() || treemapStale_)) {
            treemapStale_ = false;
            StartRelayoutTreemap();
        }
    }

    void UpdateActionButtons() {
        bool b = busy(); auto en = [&](int id, bool v) { if (HWND h = ctl(id)) EnableWindow(h, v); };
        en(kIdRefresh, !b && !smoke_); en(kIdOpenDir, !smoke_ && !selectedPath_.empty() && PathExistsRaw(selectedPath_));
        en(kIdToggleDiff, !b && growthReport_.valid); set(kIdToggleDiff, treemapDiffMode_ ? sysclean::i18n::Text(L"当前快照") : sysclean::i18n::Text(L"差异视图"));
        en(kIdUp, !b && hasCurrentSnap_ && (treemapDiffMode_ ? diffNodeIdx_ : snapNodeIdx_) != 0);
        en(kIdRootBtn, !b && hasCurrentSnap_); en(kIdApplyThr, !b && metas_.size() >= 2);
        en(kIdBaseMode, !b && metas_.size() >= 2); en(kIdCustomSnap, !b && !metas_.empty());
        int hs = selected(kIdHotspotList); en(kIdJumpTreemap, !b && growthReport_.valid && hs >= 0 && static_cast<size_t>(hs) < displayedHotspots_.size());
    }

    void UpdateTreemapControls() {
        UpdateActionButtons();
        std::wstring info = (treemapDiffMode_ && growthReport_.valid)
            ? (sysclean::i18n::Text(L"差异视图：") + NodeLabelForDiff(growthReport_.diff, diffNodeIdx_))
            : (hasCurrentSnap_ ? (sysclean::i18n::Text(L"当前快照：") + NodeLabelForSnap(currentSnap_, snapNodeIdx_)) : L"");
        if (layout_.unaccountedBytes > 0) info += sysclean::i18n::Text(L" · 未计入差额 ") + FormatBytes(layout_.unaccountedBytes);
        set(kIdMapInfo, info);
    }

    void CanvasPlotRect(D2D1_RECT_F& mapRc, float& cw, float& ch) const {
        RECT rc{}; if (canvasHwnd_) GetClientRect(canvasHwnd_, &rc);
        cw = std::max(10.0f, (rc.right - rc.left) * 96.0f / static_cast<float>(dpi));
        ch = std::max(10.0f, (rc.bottom - rc.top) * 96.0f / static_cast<float>(dpi));
        mapRc = D2D1::RectF(0.0f, kBreadcrumbH, cw, std::max(kBreadcrumbH + 10.0f, ch - kLegendH));
    }

