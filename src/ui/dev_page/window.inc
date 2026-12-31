enum DevCtlId : int {
    kLblTitle = 1001, kLblSubtitle, kChkWin, kChkWsl, kCmbDistro, kBtnLoadWsl, kLblDays, kEditDays, kLblDaysUnit,
    kLblProj, kEditProj, kBtnBrowseProj, kBtnClearProj, kLblFilter, kCmbFilter, kLblSummary, kListItems, kProgress,
    kLblStatus, kEditDetail, kBtnScan, kBtnCancel, kBtnSelectAll, kBtnSelectNone, kBtnToggleExpand, kBtnErrors, kBtnClean, kBtnSettings
};
constexpr UINT_PTR kDevTimerId = 1;

class DevPageWindow final : public ToolWindow {
public:
    explicit DevPageWindow(bool smokeMode) : smoke_(smokeMode) {}

    void init() override {
        label(kLblTitle, sysclean::i18n::Text(L"开发环境与缓存清理"), 16, 10, 928, 24, !isEmbedded());
        label(kLblSubtitle, sysclean::i18n::Text(L"Windows 安全移至回收站 · WSL 须显式触发扫描与不可逆确认 · 项目依赖仅预览"), 16, 34, 928, 18);

        // Row 1: Scope toggles + Filter + Settings toggle
        add(kChkWin, L"BUTTON", sysclean::i18n::Text(L"扫描 Windows"), 16, 62, 124, 24, WS_TABSTOP | BS_AUTOCHECKBOX);
        SendMessageW(ctl(kChkWin), BM_SETCHECK, BST_CHECKED, 0);
        add(kChkWsl, L"BUTTON", sysclean::i18n::Text(L"扫描 WSL (显式)"), 146, 62, 146, 24, WS_TABSTOP | BS_AUTOCHECKBOX);
        SendMessageW(ctl(kChkWsl), BM_SETCHECK, BST_UNCHECKED, 0);
        add(kCmbDistro, WC_COMBOBOXW, L"", 298, 59, 156, 200, WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL);
        SendMessageW(ctl(kCmbDistro), CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"全部运行中发行版")));
        SendMessageW(ctl(kCmbDistro), CB_SETCURSEL, 0, 0);
        button(kBtnLoadWsl, sysclean::i18n::Text(L"读取发行版"), 462, 57, 110, 32);

        label(kLblFilter, sysclean::i18n::Text(L"筛选:"), 614, 63, 46, 20);
        add(kCmbFilter, WC_COMBOBOXW, L"", 662, 59, 152, 200, WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL);
        for (const wchar_t* s : {sysclean::i18n::Text(L"全部条目"), sysclean::i18n::Text(L"仅可清理"), sysclean::i18n::Text(L"仅预览/只读"), sysclean::i18n::Text(L"策略已阻止"), sysclean::i18n::Text(L"仅 Windows"), sysclean::i18n::Text(L"仅 WSL"), sysclean::i18n::Text(L"仅项目")})
            SendMessageW(ctl(kCmbFilter), CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(s));
        SendMessageW(ctl(kCmbFilter), CB_SETCURSEL, 0, 0);
        button(kBtnSettings, sysclean::i18n::Text(L"扫描设置"), 824, 57, 120, 32);

        // Row 2 (collapsible scan settings): Old log days + Project folder
        label(kLblDays, sysclean::i18n::Text(L"旧日志阈值 ≥"), 16, 102, 122, 20);
        edit(kEditDays, std::to_wstring(kDevOldLogDays), 140, 97, 56, 30);
        label(kLblDaysUnit, sysclean::i18n::Text(L"天"), 202, 102, 36, 20);
        label(kLblProj, sysclean::i18n::Text(L"项目目录(仅预览):"), 248, 102, 178, 20);
        edit(kEditProj, L"", 430, 97, 348, 30);
        SendMessageW(ctl(kEditProj), EM_SETCUEBANNER, TRUE,
                     reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"可选：仅扫描项目依赖/仓库报告（只读）")));
        button(kBtnBrowseProj, sysclean::i18n::Text(L"浏览..."), 786, 96, 84, 32);
        button(kBtnClearProj, sysclean::i18n::Text(L"清空"), 876, 96, 68, 32);

        label(kLblSummary, sysclean::i18n::Text(L"未扫描：可清理 — | 已选 — | 仅预览 — | 策略阻止 —"), 16, 98, 928, 20);
        list(kListItems, 16, 122, 928, 330, {
            {sysclean::i18n::Text(L"工具 / 分组与项目"), 240},
            {sysclean::i18n::Text(L"作用域"), 104},
            {sysclean::i18n::Text(L"大小"), 104},
            {sysclean::i18n::Text(L"年龄"), 82},
            {sysclean::i18n::Text(L"风险 / 状态"), 148},
            {sysclean::i18n::Text(L"路径"), 240}
        }, true, true, 5);
        add(kProgress, PROGRESS_CLASSW, L"", 16, 460, 260, 18, PBS_SMOOTH);
        SendMessageW(ctl(kProgress), PBM_SETRANGE32, 0, 1000);
        label(kLblStatus, sysclean::i18n::Text(L"就绪"), 288, 459, 656, 20);
        add(kEditDetail, L"EDIT", L"", 16, 484, 928, 50, WS_TABSTOP | WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL);
        button(kBtnScan, sysclean::i18n::Text(L"开始扫描"), 16, 544, 104, 34);
        button(kBtnCancel, sysclean::i18n::Text(L"取消"), 128, 544, 78, 34);
        button(kBtnSelectAll, sysclean::i18n::Text(L"全选可清理"), 214, 544, 130, 34);
        button(kBtnSelectNone, sysclean::i18n::Text(L"取消全选"), 352, 544, 120, 34);
        button(kBtnToggleExpand, sysclean::i18n::Text(L"展开/折叠全部"), 480, 544, 132, 34);
        highlight(kBtnScan);
        button(kBtnErrors, sysclean::i18n::Text(L"结果/错误详情"), 684, 544, 128, 34);
        button(kBtnClean, sysclean::i18n::Text(L"清理选中"), 820, 544, 124, 34);

        if (smoke_) {
            set(kLblStatus, sysclean::i18n::Text(L"冒烟模式：未执行真实扫描或修改用户数据。"));
            set(kEditDetail, sysclean::i18n::Text(L"冒烟测试已完成控件初始化（未访问 WSL、文件系统或历史记录）。"));
        } else {
            set(kEditDetail, sysclean::i18n::Text(L"双击或按 Enter 展开/折叠分组；选中或双击条目查看完整路径与说明。依赖/模型/Docker 报告均为只读预览。"));
        }
        anchor({kLblTitle, kLblSubtitle, kLblSummary, kListItems, kLblStatus, kEditDetail}, 0, 0, 1, 0);
        anchor({kListItems}, 0, 0, 1, 1);
        anchor({kLblFilter, kCmbFilter, kBtnSettings, kBtnBrowseProj, kBtnClearProj}, 1, 0, 0, 0);
        anchor({kEditProj}, 0, 0, 1, 0);
        anchor({kProgress, kLblStatus, kEditDetail, kBtnScan, kBtnCancel, kBtnSelectAll, kBtnSelectNone, kBtnToggleExpand}, 0, 1, 0, 0);
        anchor({kBtnErrors, kBtnClean}, 1, 1, 0, 0);
        initialized_ = true;
        updateSettingsVisibility();
        relayout();
        updateButtons();
    }

    void command(int id, int code) override {
        if (id==kChkWsl && code==BN_CLICKED) {updateSettingsVisibility(); return;}
        if (id==kBtnSettings && code==BN_CLICKED) {settingsVisible_=!settingsVisible_; updateSettingsVisibility(); return;}
        if (id == kCmbFilter && code == CBN_SELCHANGE) {
            filterMode_ = static_cast<int>(SendMessageW(ctl(kCmbFilter), CB_GETCURSEL, 0, 0));
            rebuildList(); return;
        }
        if (id == kBtnCancel) {
            if (busy()) { cancel.store(true); set(kLblStatus, sysclean::i18n::Text(L"正在请求取消...")); }
            return;
        }
        if (id == kBtnErrors) { info(lastReportText_.empty() ? sysclean::i18n::Text(L"暂无结果或错误记录。") : lastReportText_); return; }
        if (busy()) return;
        switch (id) {
            case kBtnBrowseProj: { auto p = folder(); if (!p.empty()) set(kEditProj, p); break; }
            case kBtnClearProj:    set(kEditProj, L""); break;
            case kBtnLoadWsl:      startLoadDistros(); break;
            case kBtnScan:         startScan(); break;
            case kBtnClean:        startClean(); break;
            case kBtnSelectAll:    selectAllEligible(true); break;
            case kBtnSelectNone:   selectAllEligible(false); break;
            case kBtnToggleExpand: toggleExpandAll(); break;
            default: break;
        }
    }

    void notify(NMHDR* nm) override {
        if (!nm || static_cast<int>(nm->idFrom) != kListItems || populating_) return;
        if (nm->code == LVN_ITEMCHANGED) {
            auto* lv = reinterpret_cast<NMLISTVIEW*>(nm);
            if (!(lv->uChanged & LVIF_STATE)) return;
            if (lv->iItem >= 0 && static_cast<size_t>(lv->iItem) < rows_.size() &&
                (lv->uNewState & LVIS_SELECTED) && !(lv->uOldState & LVIS_SELECTED)) {
                const auto& r = rows_[static_cast<size_t>(lv->iItem)];
                if (!r.isGroup) showItemDetail(scanResult_.groups[r.groupIdx].items[r.itemIdx]);
                else {
                    const auto& g = scanResult_.groups[r.groupIdx];
                    set(kEditDetail, g.title + L" · " + g.subtitle);
                }
            }
            UINT oldS = (lv->uOldState & LVIS_STATEIMAGEMASK) >> 12;
            UINT newS = (lv->uNewState & LVIS_STATEIMAGEMASK) >> 12;
            if (oldS == newS || (newS != 1 && newS != 2)) return;
            if (lv->iItem < 0 || static_cast<size_t>(lv->iItem) >= rows_.size()) return;
            if (busy()) {
                populating_ = true;
                ListView_SetCheckState(ctl(kListItems), lv->iItem, oldS == 2 ? TRUE : FALSE);
                populating_ = false;
                return;
            }
            handleCheckToggle(static_cast<size_t>(lv->iItem), newS == 2);
        } else if (nm->code == NM_DBLCLK) {
            auto* ia = reinterpret_cast<NMITEMACTIVATE*>(nm);
            if (ia->iItem < 0 || static_cast<size_t>(ia->iItem) >= rows_.size()) return;
            const auto& r = rows_[static_cast<size_t>(ia->iItem)];
            if (r.isGroup) { scanResult_.groups[r.groupIdx].expanded = !scanResult_.groups[r.groupIdx].expanded; rebuildList(); }
            else showItemDetail(scanResult_.groups[r.groupIdx].items[r.itemIdx]);
        } else if (nm->code == LVN_KEYDOWN) {
            auto* key = reinterpret_cast<NMLVKEYDOWN*>(nm);
            if (key->wVKey == VK_RETURN) {
                int sel = selected(kListItems);
                if (sel >= 0 && static_cast<size_t>(sel) < rows_.size()) {
                    const auto& r = rows_[static_cast<size_t>(sel)];
                    if (r.isGroup) { scanResult_.groups[r.groupIdx].expanded = !scanResult_.groups[r.groupIdx].expanded; rebuildList(); }
                    else showItemDetail(scanResult_.groups[r.groupIdx].items[r.itemIdx]);
                }
            }
        }
    }

    void onAsyncFailed() override {
        KillTimer(hwnd, kDevTimerId);
        SendMessageW(ctl(kProgress), PBM_SETPOS, 0, 0);
        set(kLblStatus, sysclean::i18n::Text(L"后台操作失败，请重试。"));
        updateButtons();
    }

    bool layoutControls() override {
        if (initialized_) {
            relayout();
            return true;
        }
        return false;
    }

    bool message(UINT msg, WPARAM wp, LPARAM lp, LRESULT& out) override {
        if (msg == WM_TIMER && wp == kDevTimerId) { flushProgress(); out = 0; return true; }
        if (msg == WM_DESTROY) { KillTimer(hwnd, kDevTimerId); return false; }
        if (msg == WM_NOTIFY) {
            auto* nm = reinterpret_cast<NMHDR*>(lp);
            if (nm && static_cast<int>(nm->idFrom) == kListItems && nm->code == NM_CUSTOMDRAW) {
                out = handleCustomDraw(reinterpret_cast<NMLVCUSTOMDRAW*>(lp));
                return true;
            }
        }
        return false;
    }

private:
    struct ProgSnap { std::wstring text; int pos = 0; bool dirty = false; };
    bool smoke_ = false, initialized_ = false, populating_ = false, hasLastOpts_ = false;
    bool settingsVisible_ = false, hasScanned_ = false;
    int filterMode_ = kFilterAll; uint64_t nowUnix_ = 0;
    std::vector<std::wstring> distros_; std::vector<DevDisplayRow> rows_;
    DevScanOptions lastOpts_; DevScanResult scanResult_; std::wstring lastReportText_;
    std::mutex progMu_; ProgSnap prog_;

    void updateSettingsVisibility() {
        bool wsl = SendMessageW(ctl(kChkWsl), BM_GETCHECK, 0, 0) == BST_CHECKED;
        for (int id : {kCmbDistro, kBtnLoadWsl}) ShowWindow(ctl(id), wsl ? SW_SHOW : SW_HIDE);
        for (int id : {kLblDays, kEditDays, kLblDaysUnit, kLblProj, kEditProj, kBtnBrowseProj, kBtnClearProj})
            ShowWindow(ctl(id), settingsVisible_ ? SW_SHOW : SW_HIDE);
        set(kBtnSettings, settingsVisible_ ? sysclean::i18n::Text(L"收起设置") : sysclean::i18n::Text(L"扫描设置"));
        if (initialized_) relayout();
    }

    void relayout() {
        RECT rc{}; GetClientRect(hwnd, &rc);
        int sx = isEmbedded() ? GetScrollPos(hwnd, SB_HORZ) : 0;
        int sy = isEmbedded() ? GetScrollPos(hwnd, SB_VERT) : 0;
        int cw = isEmbedded() ? (std::max)(px(960), static_cast<int>(rc.right - rc.left))
                              : (std::max)(px(760), static_cast<int>(rc.right - rc.left));
        int ch = isEmbedded() ? (std::max)(px(620), static_cast<int>(rc.bottom - rc.top))
                              : (std::max)(px(480), static_cast<int>(rc.bottom - rc.top));
        int pad = px(16), w = cw - pad * 2;
        bool narrow = (cw < px(912));

        HDWP hdwp = BeginDeferWindowPos(28);
        auto placeCtl = [&](int id, int x, int y, int bw, int bh) {
            HWND h = ctl(id);
            if (!h) return;
            if (hdwp) {
                hdwp = DeferWindowPos(hdwp, h, nullptr, x, y, bw, bh, SWP_NOZORDER | SWP_NOACTIVATE);
            } else {
                SetWindowPos(h, nullptr, x, y, bw, bh, SWP_NOZORDER | SWP_NOACTIVATE);
            }
        };

        int shift = isEmbedded() ? px(24) : 0;
        placeCtl(kLblTitle, pad - sx, px(10) - sy, w, px(24));
        placeCtl(kLblSubtitle, pad - sx, px(34) - shift - sy, w, px(18));

        // Row 1: Scope checkboxes + WSL controls on left; filter + settings on right
        placeCtl(kChkWin, pad - sx, px(62) - shift - sy, px(124), px(24));
        placeCtl(kChkWsl, pad + px(130) - sx, px(62) - shift - sy, px(146), px(24));
        placeCtl(kCmbDistro, pad + px(282) - sx, px(59) - shift - sy, px(156), px(200));
        placeCtl(kBtnLoadWsl, pad + px(446) - sx, px(57) - shift - sy, px(110), px(32));

        int filterY = (narrow ? px(95) : px(57)) - shift;
        int btnSetW = px(120), cmbFltW = px(152), lblFltW = px(46);
        int rightX = cw - pad - sx;
        placeCtl(kBtnSettings, rightX - btnSetW, filterY - sy, btnSetW, px(32));
        placeCtl(kCmbFilter, rightX - btnSetW - px(8) - cmbFltW, filterY + px(2) - sy, cmbFltW, px(200));
        placeCtl(kLblFilter, rightX - btnSetW - px(8) - cmbFltW - px(4) - lblFltW, filterY + px(6) - sy, lblFltW, px(20));

        int nextY = (narrow ? px(133) : px(95)) - shift;
        if (settingsVisible_) {
            int rowY = nextY;
            placeCtl(kLblDays, pad - sx, rowY + px(6) - sy, px(122), px(20));
            placeCtl(kEditDays, pad + px(124) - sx, rowY + px(1) - sy, px(56), px(30));
            placeCtl(kLblDaysUnit, pad + px(186) - sx, rowY + px(6) - sy, px(36), px(20));
            int lblProjX = pad + px(232);
            int editProjX = lblProjX + px(182);
            int btnClrW = px(68), btnBrwW = px(84);
            int editProjW = (std::max)(px(140), (cw - pad) - btnClrW - px(6) - btnBrwW - px(8) - editProjX);
            placeCtl(kLblProj, lblProjX - sx, rowY + px(6) - sy, px(178), px(20));
            placeCtl(kEditProj, editProjX - sx, rowY + px(1) - sy, editProjW, px(30));
            placeCtl(kBtnBrowseProj, cw - pad - btnClrW - px(6) - btnBrwW - sx, rowY - sy, btnBrwW, px(32));
            placeCtl(kBtnClearProj, cw - pad - btnClrW - sx, rowY - sy, btnClrW, px(32));
            nextY += px(38);
        }

        int summaryY = nextY + px(2);
        int listTop = summaryY + px(24);
        int bottomRowsH = narrow ? px(164) : px(124);
        int listH = (std::max)(px(160), ch - listTop - bottomRowsH);
        placeCtl(kLblSummary, pad - sx, summaryY - sy, w, px(20));
        placeCtl(kListItems, pad - sx, listTop - sy, w, listH);

        int yP = listTop + listH + px(8);
        int yD = yP + px(24);
        int yB = yD + px(58);
        placeCtl(kProgress, pad - sx, yP - sy, px(260), px(18));
        placeCtl(kLblStatus, pad + px(272) - sx, yP - px(1) - sy, (std::max)(px(120), w - px(272)), px(20));
        placeCtl(kEditDetail, pad - sx, yD - sy, w, px(50));

        placeCtl(kBtnScan, pad - sx, yB - sy, px(104), px(34));
        placeCtl(kBtnCancel, pad + px(112) - sx, yB - sy, px(78), px(34));
        placeCtl(kBtnSelectAll, pad + px(198) - sx, yB - sy, px(130), px(34));
        placeCtl(kBtnSelectNone, pad + px(336) - sx, yB - sy, px(120), px(34));
        placeCtl(kBtnToggleExpand, pad + px(464) - sx, yB - sy, px(132), px(34));
        int yB2 = narrow ? yB + px(40) : yB;
        placeCtl(kBtnErrors, cw - pad - px(260) - sx, yB2 - sy, px(128), px(34));
        placeCtl(kBtnClean, cw - pad - px(124) - sx, yB2 - sy, px(124), px(34));

        if (hdwp) EndDeferWindowPos(hdwp);

        // Auto-fit Path column (index 5) using actual client width (excludes vertical scrollbar)
        fitListColumns(ctl(kListItems), 5);
    }

    void updateButtons() {
        bool b = busy(), has = !scanResult_.groups.empty();
        size_t sel = scanResult_.TotalSelectedCount();
        for (int id : {kBtnBrowseProj, kBtnClearProj, kChkWin, kChkWsl, kCmbDistro, kEditDays, kEditProj})
            EnableWindow(ctl(id), !b);
        EnableWindow(ctl(kBtnScan), !b && !smoke_);
        EnableWindow(ctl(kBtnLoadWsl), !b && !smoke_);
        EnableWindow(ctl(kBtnCancel), b);
        EnableWindow(ctl(kBtnSelectAll), !b && has);
        EnableWindow(ctl(kBtnSelectNone), !b && sel > 0);
        EnableWindow(ctl(kBtnToggleExpand), !b && has);
        EnableWindow(ctl(kBtnClean), !b && !smoke_ && sel > 0);
        EnableWindow(ctl(kBtnErrors), !b && !lastReportText_.empty());
        highlight(kBtnClean, sel > 0);
        highlight(kBtnScan, sel == 0);
    }

    void setProgress(const std::wstring& m, double p) {
        std::lock_guard<std::mutex> lk(progMu_);
        prog_.text = m; prog_.pos = static_cast<int>(std::clamp(p, 0.0, 1.0) * 1000.0); prog_.dirty = true;
    }

    void flushProgress() {
        ProgSnap s;
        { std::lock_guard<std::mutex> lk(progMu_); if (!prog_.dirty) return; s = prog_; prog_.dirty = false; }
        set(kLblStatus, s.text);
        SendMessageW(ctl(kProgress), PBM_SETPOS, static_cast<WPARAM>(s.pos), 0);
    }

    void startLoadDistros() {
        if (smoke_ || busy()) return;
        set(kLblStatus, sysclean::i18n::Text(L"正在读取可用 WSL 发行版..."));
        SendMessageW(ctl(kProgress), PBM_SETPOS, 200, 0);
        auto out = std::make_shared<std::vector<std::wstring>>();
        SetTimer(hwnd, kDevTimerId, 150, nullptr);
        async([out]() { *out = DevEnvironmentScanner::ListAvailableWslDistros(); },
              [this, out]() {
                  KillTimer(hwnd, kDevTimerId);
                  distros_ = *out;
                  HWND cmb = ctl(kCmbDistro);
                  SendMessageW(cmb, CB_RESETCONTENT, 0, 0);
                  SendMessageW(cmb, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"全部运行中发行版")));
                  for (const auto& d : distros_) SendMessageW(cmb, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(d.c_str()));
                  SendMessageW(cmb, CB_SETCURSEL, 0, 0);
                  SendMessageW(ctl(kProgress), PBM_SETPOS, 1000, 0);
                  set(kLblStatus, distros_.empty() ? sysclean::i18n::Text(L"未检测到可用的 WSL 发行版。")
                                                   : sysclean::i18n::Text(L"已读取 ") + std::to_wstring(distros_.size()) + sysclean::i18n::Text(L" 个 WSL 发行版。"));
                  updateButtons();
              });
        updateButtons();
    }

    void startScan() {
        if (smoke_ || busy()) return;
        bool wantWin = SendMessageW(ctl(kChkWin), BM_GETCHECK, 0, 0) == BST_CHECKED;
        bool wantWsl = SendMessageW(ctl(kChkWsl), BM_GETCHECK, 0, 0) == BST_CHECKED;
        std::wstring proj = util::Trim(text(kEditProj));
        if (!wantWin && !wantWsl && proj.empty()) { info(sysclean::i18n::Text(L"请至少勾选 Windows/WSL 扫描，或指定项目目录。")); return; }
        std::wstring rawDays = util::Trim(text(kEditDays));
        int days = ParseDaysText(rawDays);
        if (!rawDays.empty() && std::to_wstring(days) != rawDays) {
            set(kLblStatus, sysclean::i18n::Text(L"旧日志阈值已按安全下限调整为 ") + std::to_wstring(days) + L" " + sysclean::i18n::Text(L"天"));
        }
        set(kEditDays, std::to_wstring(days));
        DevScanOptions opts;
        opts.scanWindows = wantWin; opts.scanWsl = wantWsl; opts.projectRoot = proj;
        opts.oldLogDays = days; opts.includeDockerReport = wantWin;
        if (wantWsl) {
            int si = static_cast<int>(SendMessageW(ctl(kCmbDistro), CB_GETCURSEL, 0, 0));
            if (si > 0 && static_cast<size_t>(si - 1) < distros_.size()) {
                const auto& d = distros_[static_cast<size_t>(si - 1)];
                if (!DevEnvironmentScanner::IsSafeWslDistroName(d)) { info(sysclean::i18n::Text(L"所选 WSL 发行版名称不合法。")); return; }
                opts.wslDistros.push_back(d);
            }
        }
        lastOpts_ = opts; hasLastOpts_ = true;
        launchScanAsync(opts, L"");
    }

    void launchScanAsync(const DevScanOptions& opts, const std::wstring& preserveReport) {
        auto res = std::make_shared<DevScanResult>();
        set(kLblStatus, sysclean::i18n::Text(L"正在扫描开发环境..."));
        SendMessageW(ctl(kProgress), PBM_SETPOS, 0, 0);
        SetTimer(hwnd, kDevTimerId, 150, nullptr);
        async([this, opts, res]() {
                  DevEnvironmentScanner sc;
                  *res = sc.Scan(opts, cancel, [this](const DevProgress& p) {
                      setProgress(p.phase + (p.currentTarget.empty() ? L"" : L" · " + p.currentTarget), p.progress01);
                  });
              },
              [this, res, preserveReport]() {
                  KillTimer(hwnd, kDevTimerId);
                  scanResult_ = std::move(*res);
                  scanResult_.RecalculateTotals();
                  hasScanned_ = true;
                  nowUnix_ = util::NowUnixSeconds();
                  for (auto& g : scanResult_.groups) g.expanded = true;
                  rebuildList();
                  SendMessageW(ctl(kProgress), PBM_SETPOS, scanResult_.cancelled ? 0 : 1000, 0);
                  std::wstring notes = preserveReport;
                  if (scanResult_.projectLimitHit || !scanResult_.warnings.empty() || !scanResult_.notes.empty()) {
                      if (!notes.empty()) notes += sysclean::i18n::Text(L"\r\n--- 刷新扫描提示 ---\r\n");
                      if (scanResult_.projectLimitHit) notes += sysclean::i18n::Text(L"• 项目目录扫描已达上限，仅显示部分只读统计。\r\n");
                      for (const auto& w : scanResult_.warnings) notes += sysclean::i18n::Text(L"• [警告] ") + w + L"\r\n";
                      for (const auto& n : scanResult_.notes) notes += L"• " + n + L"\r\n";
                  }
                  if (!notes.empty()) lastReportText_ = notes;
                  set(kLblStatus, scanResult_.cancelled ? sysclean::i18n::Text(L"扫描已取消，结果不完整，请重新扫描。") : scanResult_.FormatSummary());
                  updateButtons();
              });
        updateButtons();
    }

    void startClean() {
        if (smoke_ || busy()) return;
        for (auto& g : scanResult_.groups)
            for (auto& it : g.items)
                if (it.selected && !IsSelectableForClean(it)) it.selected = false;
        scanResult_.RecalculateTotals();
        auto cs = BuildCleanConfirmMessage(scanResult_);
        if (cs.winCount == 0 && cs.wslCount == 0) {
            info(sysclean::i18n::Text(L"当前没有可清理的已选项目。依赖、模型、Docker 报告及策略阻止项禁止清理。"));
            rebuildList(); updateButtons(); return;
        }
        if (!confirm(cs.message)) return;

        DevCleanOptions opts;
        opts.confirmWslClean = cs.hasWsl;
        opts.oldLogDays = hasLastOpts_ ? ClampOldLogDays(lastOpts_.oldLogDays) : kDevOldLogDays;
        opts.historyRecordFn = RecordDevHistory;
        bool okWsl = cs.hasWsl;
        opts.wslConfirmCallback = [okWsl](const std::vector<DevTarget>&) { return okWsl; };

        auto copyScan = std::make_shared<DevScanResult>(scanResult_);
        auto cleanRes = std::make_shared<DevCleanResult>();
        set(kLblStatus, sysclean::i18n::Text(L"正在清理所选缓存..."));
        SendMessageW(ctl(kProgress), PBM_SETPOS, 0, 0);
        SetTimer(hwnd, kDevTimerId, 150, nullptr);
        async([this, copyScan, opts, cleanRes]() {
                  DevEnvironmentScanner sc;
                  *cleanRes = sc.Clean(*copyScan, opts, cancel, [this](const DevProgress& p) {
                      setProgress(p.phase + (p.currentTarget.empty() ? L"" : L" · " + p.currentTarget), p.progress01);
                  });
              },
              [this, copyScan, cleanRes]() {
                  KillTimer(hwnd, kDevTimerId);
                  scanResult_ = std::move(*copyScan);
                  scanResult_.RecalculateTotals();
                  std::wstring sum = cleanRes->FormatSummary(), errs = FormatCleanErrorsSummary(*cleanRes);
                  std::wstring rep = sum + L"\r\n";
                  for (const auto& n : cleanRes->notes) rep += L"• " + n + L"\r\n";
                  if (!errs.empty()) rep += sysclean::i18n::Text(L"\r\n异常 / 跳过条目：\r\n") + errs;
                  lastReportText_ = rep;
                  set(kEditDetail, sum + (cleanRes->errorsCount ? sysclean::i18n::Text(L"（存在错误，点击“结果/错误详情”查看）") : L""));
                  set(kLblStatus, sum);
                  SendMessageW(ctl(kProgress), PBM_SETPOS, cleanRes->cancelled ? 0 : 1000, 0);
                  rebuildList(); updateButtons();
                  info((cleanRes->errorsCount || cleanRes->itemsSkippedLocked ||
                        cleanRes->itemsSkippedUnsafe || cleanRes->itemsSkippedPolicy) ? rep : sum);
                  if (!cleanRes->cancelled && hasLastOpts_ && (cleanRes->itemsRecycled || cleanRes->itemsWslCleaned))
                      launchScanAsync(lastOpts_, rep);
              });
        updateButtons();
    }

    void handleCheckToggle(size_t rowIdx, bool checked) {
        const auto r = rows_[rowIdx];
        if (r.isGroup) {
            auto st = SetGroupSelection(scanResult_.groups[r.groupIdx], checked);
            if (checked && st.skipped)
                set(kEditDetail, st.changed ? sysclean::i18n::Text(L"已勾选 ") + std::to_wstring(st.changed) + sysclean::i18n::Text(L" 项可清理项，跳过 ") +
                                                  std::to_wstring(st.skipped) + sysclean::i18n::Text(L" 项仅预览/受保护项。")
                                            : sysclean::i18n::Text(L"该分组全部为仅预览、策略阻止或不可清理项，已拒绝勾选。"));
        } else {
            auto& it = scanResult_.groups[r.groupIdx].items[r.itemIdx];
            std::wstring reason;
            SetItemSelection(it, checked, reason);
            if (!reason.empty()) { set(kEditDetail, reason); set(kLblStatus, reason); }
            else showItemDetail(it);
        }
        scanResult_.RecalculateTotals(); syncCheckboxes(); updateButtons();
    }

    void selectAllEligible(bool select) {
        size_t ch = 0, sk = 0;
        for (auto& g : scanResult_.groups) {
            for (auto& it : g.items) {
                if (!TargetMatchesFilter(it, filterMode_)) continue;
                if (!select) { if (it.selected) { it.selected = false; ++ch; } }
                else if (IsSelectableForClean(it)) { if (!it.selected) { it.selected = true; ++ch; } }
                else if (!it.cleaned) { it.selected = false; ++sk; }
            }
        }
        scanResult_.RecalculateTotals(); syncCheckboxes(); updateButtons();
        if (select && ch == 0 && sk == 0 && filterMode_ != kFilterAll && !scanResult_.groups.empty()) {
            set(kLblStatus, sysclean::i18n::Text(L"按当前筛选无可清理项；可切换为「全部条目」后重试。"));
        } else {
            set(kLblStatus, select ? sysclean::i18n::Text(L"已选 ") + std::to_wstring(ch) + sysclean::i18n::Text(L" 项可清理（跳过 ") +
                                         std::to_wstring(sk) + sysclean::i18n::Text(L" 项仅预览/受保护）。")
                                   : sysclean::i18n::Text(L"已清空所有勾选。"));
        }
    }

    void toggleExpandAll() {
        bool any = false;
        for (const auto& g : scanResult_.groups) if (!g.expanded) { any = true; break; }
        for (auto& g : scanResult_.groups) g.expanded = any;
        rebuildList();
    }

    void rebuildList() {
        populating_ = true;
        HWND lv = ctl(kListItems);
        SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
        clear(kListItems);
        rows_ = BuildDevDisplayRows(scanResult_, filterMode_);
        uint64_t now = nowUnix_ ? nowUnix_ : util::NowUnixSeconds();
        for (const auto& r : rows_) {
            if (r.isGroup) {
                const auto& g = scanResult_.groups[r.groupIdx];
                std::wstring sz = util::FormatBytes(g.cleanableBytes);
                if (g.reportOnlyBytes) sz += sysclean::i18n::Text(L" / 预") + util::FormatBytes(g.reportOnlyBytes);
                std::wstring rk = g.cleanableCount ? sysclean::i18n::Text(L"可清理 ") + std::to_wstring(g.cleanableCount) + sysclean::i18n::Text(L" 项")
                                                   : (g.blockedBytes ? sysclean::i18n::Text(L"策略阻止") : sysclean::i18n::Text(L"仅预览分组"));
                int i = row(kListItems, {(g.expanded ? L"▾ " : L"▸ ") + g.title + L" (" + std::to_wstring(g.itemCount) + sysclean::i18n::Text(L" 项)"),
                                         FormatScopeCell(g.scope, g.distro), sz, L"—", rk, g.subtitle});
                ListView_SetCheckState(lv, i, g.CheckState() == 2 ? TRUE : FALSE);
            } else {
                const auto& it = scanResult_.groups[r.groupIdx].items[r.itemIdx];
                int i = row(kListItems, {L"      └  " + it.categoryLabel + (it.detail.empty() ? L"" : L" · " + it.detail),
                                         FormatScopeCell(it.scope, it.distro), util::FormatBytes(it.sizeBytes),
                                         FormatAgeText(it.lastModifiedUnix, now), FormatRiskBadge(it), it.path});
                ListView_SetCheckState(lv, i, it.selected ? TRUE : FALSE);
            }
        }
        SendMessageW(lv, WM_SETREDRAW, TRUE, 0); fitListColumns(lv, 5); InvalidateRect(lv, nullptr, TRUE);
        populating_ = false;
        if (hasScanned_ && rows_.empty()) {
            if (scanResult_.groups.empty()) {
                set(kEditDetail, scanResult_.cancelled ? sysclean::i18n::Text(L"扫描已取消，结果不完整，请重新扫描。")
                                                       : sysclean::i18n::Text(L"扫描结果为空（当前范围未发现缓存或预览项）。"));
            } else if (filterMode_ != kFilterAll) {
                set(kEditDetail, sysclean::i18n::Text(L"当前筛选无匹配项；切换回「全部条目」可查看全部结果。"));
            }
        } else if (hasScanned_ && !scanResult_.groups.empty()) {
            bool anyCleanable = false;
            for (const auto& g : scanResult_.groups)
                if (g.cleanableCount > 0) { anyCleanable = true; break; }
            if (!anyCleanable)
                set(kEditDetail, sysclean::i18n::Text(L"扫描结果均为预览或受保护项，无可清理项。"));
        }
        updateSummary();
    }

    void syncCheckboxes() {
        populating_ = true;
        HWND lv = ctl(kListItems);
        for (size_t i = 0; i < rows_.size(); ++i) {
            const auto& r = rows_[i];
            BOOL want = r.isGroup ? (scanResult_.groups[r.groupIdx].CheckState() == 2 ? TRUE : FALSE)
                                  : (scanResult_.groups[r.groupIdx].items[r.itemIdx].selected ? TRUE : FALSE);
            BOOL cur = ListView_GetCheckState(lv, static_cast<int>(i)) ? TRUE : FALSE;
            if (cur != want) ListView_SetCheckState(lv, static_cast<int>(i), want);
        }
        populating_ = false; updateSummary();
    }

    void updateSummary() {
        if (!hasScanned_) {
            set(kLblSummary, sysclean::i18n::Text(L"未扫描：可清理 — | 已选 — | 仅预览 — | 策略阻止 —"));
            return;
        }
        size_t hiddenSel = 0;
        if (filterMode_ != kFilterAll) {
            for (const auto& g : scanResult_.groups)
                for (const auto& it : g.items)
                    if (it.selected && !TargetMatchesFilter(it, filterMode_)) ++hiddenSel;
        }
        std::wstring s;
        if (scanResult_.cancelled) s += sysclean::i18n::Text(L"扫描不完整 · ");
        s += sysclean::i18n::Text(L"可清理 ") + util::FormatBytes(scanResult_.totalCleanableBytes) +
             sysclean::i18n::Text(L" | 已选 ") + std::to_wstring(scanResult_.TotalSelectedCount()) +
             sysclean::i18n::Text(L" 项 (") + util::FormatBytes(scanResult_.TotalSelectedBytes()) + L")" +
             sysclean::i18n::Text(L" | 仅预览 ") + util::FormatBytes(scanResult_.totalReportOnlyBytes) +
             sysclean::i18n::Text(L" | 策略阻止 ") + util::FormatBytes(scanResult_.totalBlockedBytes);
        if (hiddenSel > 0) s += sysclean::i18n::Text(L"   ·   筛选外已选 ") + std::to_wstring(hiddenSel);
        if (scanResult_.HasSelectedWsl()) s += sysclean::i18n::Text(L" | 含 WSL 不可逆项");
        if (scanResult_.cancelled) s += sysclean::i18n::Text(L"（含取消前的部分结果）");
        set(kLblSummary, s);
    }

    void showItemDetail(const DevTarget& it) {
        std::wstring d = FormatScopeCell(it.scope, it.distro) + L" · " +
                         DevEnvironmentScanner::KindDisplayName(it.kind) + L" · " +
                         util::FormatBytes(it.sizeBytes) + L" · " + util::FormatCount(it.fileCount) +
                         sysclean::i18n::Text(L" 文件\r\n") + it.path;
        if (!it.blockedReason.empty()) d += sysclean::i18n::Text(L"  [阻止: ") + it.blockedReason + L"]";
        else if (IsPreviewOnlyTarget(it)) d += sysclean::i18n::Text(L"  [仅预览，禁止清理]");
        set(kEditDetail, d);
    }

    LRESULT handleCustomDraw(NMLVCUSTOMDRAW* cd) {
        if (!cd) return CDRF_DODEFAULT;
        if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
        if (cd->nmcd.dwDrawStage == CDDS_ITEMPOSTPAINT) {
            size_t idx = static_cast<size_t>(cd->nmcd.dwItemSpec);
            if (idx < rows_.size() && !rows_[idx].isGroup) {
                RECT rc{};
                ListView_GetItemRect(cd->nmcd.hdr.hwndFrom, static_cast<int>(idx), &rc, LVIR_BOUNDS);
                int gx = rc.left + px(30);
                RECT guide{gx, rc.top, gx + (std::max)(2, px(2)), rc.bottom};
                COLORREF col = isHighContrast() ? GetSysColor(COLOR_GRAYTEXT) : palette().divider.ToColorRef();
                HBRUSH br = CreateSolidBrush(col);
                FillRect(cd->nmcd.hdc, &guide, br);
                DeleteObject(br);
            }
            return CDRF_DODEFAULT;
        }
        if (cd->nmcd.dwDrawStage != CDDS_ITEMPREPAINT) return CDRF_DODEFAULT;
        size_t idx = static_cast<size_t>(cd->nmcd.dwItemSpec);
        if (idx >= rows_.size()) return CDRF_DODEFAULT;
        const auto& r = rows_[idx];
        if (isHighContrast()) {
            cd->clrTextBk = GetSysColor(COLOR_WINDOW);
            cd->clrText = GetSysColor(COLOR_WINDOWTEXT);
            return r.isGroup ? CDRF_NEWFONT : (CDRF_NEWFONT | CDRF_NOTIFYPOSTPAINT);
        }
        if (r.isGroup) {
            cd->clrTextBk = dark ? RGB(29, 35, 46) : RGB(230, 238, 250);
            cd->clrText = dark ? RGB(237, 241, 248) : RGB(22, 32, 50);
            return CDRF_NEWFONT;
        } else {
            const auto& it = scanResult_.groups[r.groupIdx].items[r.itemIdx];
            cd->clrTextBk = dark ? RGB(23, 27, 35) : RGB(255, 255, 255);
            cd->clrText = it.blockedByPolicy ? (dark ? RGB(255, 146, 155) : RGB(180, 40, 40))
                        : IsPreviewOnlyTarget(it) ? (dark ? RGB(167, 178, 195) : RGB(100, 114, 136))
                        : it.scope == DevScope::Wsl ? (dark ? RGB(241, 190, 114) : RGB(160, 84, 0))
                        : (dark ? RGB(237, 241, 248) : RGB(24, 34, 52));
            return CDRF_NEWFONT | CDRF_NOTIFYPOSTPAINT;
        }
    }
};
