public:
    SIZE designSize() const override {return {896,528};}
    explicit HistoryWindow(bool smokeMode)
        : smoke_(smokeMode) {
        if (!smoke_) {
            historyDir_ = OperationHistory::DefaultHistoryDirectory();
            backupDir_ = BackupManager().BackupDirectory();
        }
    }

    void init() override {
        // Top navigation bar (fits 896x528 collapsed-nav viewport & expands smoothly)
        button(ID_TAB_HISTORY, sysclean::i18n::Text(L"历史操作记录"), 16, 8, 178, 32);
        button(ID_TAB_BACKUPS, sysclean::i18n::Text(L"注册表备份与恢复"), 202, 8, 224, 32);
        label(ID_LBL_DIR, smoke_ ? sysclean::i18n::Text(L"冒烟模式：仅演示内存数据，不访问或修改真实用户数据") : (sysclean::i18n::Text(L"历史目录: ") + historyDir_),
              438, 15, 442, 20);
        ApplyStaticStyle(ctl(ID_LBL_DIR), SS_PATHELLIPSIS);

        // View 0: 2-row filter bar + list + details + actions (English & narrow-screen safe)
        label(ID_HIST_DATE_LBL, sysclean::i18n::Text(L"时间:"), 16, 53, 46, 20);
        add(ID_HIST_DATE, WC_COMBOBOXW, L"", 64, 49, 124, 180, WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL);
        for (const wchar_t* s : {sysclean::i18n::Text(L"全部时间"), sysclean::i18n::Text(L"近 24 小时"), sysclean::i18n::Text(L"近 7 天"), sysclean::i18n::Text(L"近 30 天"), sysclean::i18n::Text(L"近 90 天")}) {
            SendMessageW(ctl(ID_HIST_DATE), CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(s));
        }
        SendMessageW(ctl(ID_HIST_DATE), CB_SETCURSEL, 0, 0);

        label(ID_HIST_ACTION_LBL, sysclean::i18n::Text(L"类型:"), 198, 53, 46, 20);
        add(ID_HIST_ACTION, WC_COMBOBOXW, L"", 246, 49, 152, 220, WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL);
        label(ID_HIST_STATUS_LBL, sysclean::i18n::Text(L"状态:"), 408, 53, 54, 20);
        add(ID_HIST_STATUS, WC_COMBOBOXW, L"", 464, 49, 128, 180, WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL);
        button(ID_HIST_RESET, sysclean::i18n::Text(L"重置"), 698, 48, 88, 28);
        button(ID_HIST_REFRESH, sysclean::i18n::Text(L"刷新"), 794, 48, 86, 28);

        label(ID_HIST_SEARCH_LBL, sysclean::i18n::Text(L"搜索:"), 16, 87, 56, 20);
        edit(ID_HIST_SEARCH, L"", 74, 83, 280, 26);
        label(ID_HIST_SUMMARY, sysclean::i18n::Text(L"就绪"), 366, 87, 514, 20);
        ApplyStaticStyle(ctl(ID_HIST_SUMMARY), SS_ENDELLIPSIS);

        histColWidths_ = {136, 96, 180, 72, 54, 80, 84, 96, 96};
        list(ID_HIST_LIST, 16, 118, 864, 190, {
            {sysclean::i18n::Text(L"时间"), histColWidths_[0]},
            {sysclean::i18n::Text(L"操作类型"), histColWidths_[1]},
            {sysclean::i18n::Text(L"目标对象"), histColWidths_[2]},
            {sysclean::i18n::Text(L"状态"), histColWidths_[3]},
            {sysclean::i18n::Text(L"数量"), histColWidths_[4]},
            {sysclean::i18n::Text(L"永久释放"), histColWidths_[5]},
            {sysclean::i18n::Text(L"移入回收站"), histColWidths_[6]},
            {sysclean::i18n::Text(L"备份"), histColWidths_[7]},
            {sysclean::i18n::Text(L"记录 ID"), histColWidths_[8]}
        }, false, true, 2);
        RightAlignListColumns(ctl(ID_HIST_LIST), {4, 5, 6});
        SetHeaderSortIndicator(ctl(ID_HIST_LIST), vm_.histSortCol, vm_.histSortAsc);

        label(ID_HIST_DET_LBL, sysclean::i18n::Text(L"操作详情"), 16, 316, 260, 20);
        button(ID_HIST_COPY, sysclean::i18n::Text(L"复制完整路径"), 752, 312, 128, 26);
        add(ID_HIST_DETAIL, L"EDIT", L"", 16, 342, 864, 110,
            WS_TABSTOP | WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL);

        button(ID_HIST_EXPORT, sysclean::i18n::Text(L"导出 CSV..."), 16, 460, 128, 32);
        button(ID_HIST_RECYCLE, sysclean::i18n::Text(L"打开回收站"), 152, 460, 150, 32);
        button(ID_HIST_CLEAR, sysclean::i18n::Text(L"清除历史记录"), 746, 460, 134, 32);

        // View 1: Registry backups + inspection + import/delete
        label(ID_BKP_SUMMARY, sysclean::i18n::Text(L"就绪"), 16, 53, 502, 20);
        ApplyStaticStyle(ctl(ID_BKP_SUMMARY), SS_ENDELLIPSIS);
        button(ID_BKP_OPENDIR, sysclean::i18n::Text(L"打开备份目录"), 528, 48, 164, 28);
        button(ID_BKP_INSPECT, sysclean::i18n::Text(L"检查"), 700, 48, 86, 28);
        button(ID_BKP_REFRESH, sysclean::i18n::Text(L"刷新"), 794, 48, 86, 28);

        bkpColWidths_ = {220, 136, 78, 76, 176, 112};
        list(ID_BKP_LIST, 16, 84, 864, 200, {
            {sysclean::i18n::Text(L"备份文件名"), bkpColWidths_[0]},
            {sysclean::i18n::Text(L"修改时间"), bkpColWidths_[1]},
            {sysclean::i18n::Text(L"大小"), bkpColWidths_[2]},
            {sysclean::i18n::Text(L"键/值数"), bkpColWidths_[3]},
            {sysclean::i18n::Text(L"来源与安全状态"), bkpColWidths_[4]},
            {sysclean::i18n::Text(L"SHA-256 前缀"), bkpColWidths_[5]}
        }, false, true, 0);
        RightAlignListColumns(ctl(ID_BKP_LIST), {2, 3});
        SetHeaderSortIndicator(ctl(ID_BKP_LIST), vm_.bkpSortCol, vm_.bkpSortAsc);

        button(ID_BKP_MODE_INFO, sysclean::i18n::Text(L"概览与警告"), 16, 292, 172, 28);
        button(ID_BKP_MODE_KEYS, sysclean::i18n::Text(L"受影响键"), 194, 292, 122, 28);
        button(ID_BKP_MODE_RAW, sysclean::i18n::Text(L"文件内容"), 322, 292, 122, 28);
        label(ID_BKP_ORIGIN_HINT, L"", 454, 296, 426, 20);
        ApplyStaticStyle(ctl(ID_BKP_ORIGIN_HINT), SS_ENDELLIPSIS);
        add(ID_BKP_DETAIL, L"EDIT", L"", 16, 326, 864, 126,
            WS_TABSTOP | WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL);

        button(ID_BKP_IMPORT, sysclean::i18n::Text(L"安全导入备份..."), 16, 460, 186, 32);
        button(ID_BKP_DELETE, sysclean::i18n::Text(L"删除备份"), 210, 460, 122, 32);
        button(ID_BKP_COPY, sysclean::i18n::Text(L"复制完整路径"), 340, 460, 124, 32);
        label(ID_BKP_RESULT_HINT, sysclean::i18n::Text(L"注册表恢复不能恢复已删除文件。"), 474, 466, 406, 20);
        ApplyStaticStyle(ctl(ID_BKP_RESULT_HINT), SS_PATHELLIPSIS);

        label(ID_STATUS, sysclean::i18n::Text(L"就绪"), 16, 498, 864, 22);
        ApplyStaticStyle(ctl(ID_STATUS), SS_PATHELLIPSIS);

        anchor({ID_LBL_DIR, ID_BKP_SUMMARY}, 0, 0, 1, 0);
        anchor({ID_HIST_SEARCH}, 0, 0, 0.45f, 0);
        anchor({ID_HIST_SUMMARY}, 0.45f, 0, 0.55f, 0);
        anchor({ID_HIST_RESET, ID_HIST_REFRESH, ID_BKP_OPENDIR, ID_BKP_INSPECT, ID_BKP_REFRESH}, 1, 0, 0, 0);
        anchor({ID_HIST_LIST, ID_BKP_LIST}, 0, 0, 1, 0.55f);
        anchor({ID_HIST_DET_LBL, ID_BKP_MODE_INFO, ID_BKP_MODE_KEYS, ID_BKP_MODE_RAW}, 0, 0.55f, 0, 0);
        anchor({ID_HIST_COPY}, 1, 0.55f, 0, 0);
        anchor({ID_BKP_ORIGIN_HINT}, 0, 0.55f, 1, 0);
        anchor({ID_HIST_DETAIL, ID_BKP_DETAIL}, 0, 0.55f, 1, 0.45f);
        anchor({ID_HIST_EXPORT, ID_HIST_RECYCLE, ID_BKP_IMPORT, ID_BKP_DELETE, ID_BKP_COPY}, 0, 1, 0, 0);
        anchor({ID_HIST_CLEAR}, 1, 1, 0, 0);
        anchor({ID_STATUS, ID_BKP_RESULT_HINT}, 0, 1, 1, 0);
        SetBackupMode(0);
        SwitchView(0);
        if (smoke_) {
            vm_.PopulateSmokeData(util::NowUnixSeconds());
            RefillFacetCombos();
            ApplyAndRenderHistory();
            RenderBackups();
            set(ID_STATUS, sysclean::i18n::Text(L"冒烟模式已加载演示数据（未访问真实磁盘或注册表）"));
        } else {
            ReloadHistoryAsync();
        }
    }

    void command(int id, int code) override {
        if (updating_) return;
        switch (id) {
            case ID_TAB_HISTORY: SwitchView(0); break;
            case ID_TAB_BACKUPS:
                SwitchView(1);
                if (!smoke_ && !backupsLoaded_ && !busy()) ReloadBackupsAsync();
                break;

            case ID_HIST_DATE:
            case ID_HIST_ACTION:
            case ID_HIST_STATUS:
                if (code == CBN_SELCHANGE) ReadFiltersAndApply();
                break;
            case ID_HIST_SEARCH:
                if (code == EN_CHANGE) ReadFiltersAndApply();
                break;
            case ID_HIST_RESET:
                ResetHistoryFilters();
                break;
            case ID_HIST_REFRESH:
                if (smoke_) set(ID_STATUS, sysclean::i18n::Text(L"冒烟模式：不读取真实历史文件"));
                else ReloadHistoryAsync();
                break;
            case ID_HIST_EXPORT:
                ExportCsvAction();
                break;
            case ID_HIST_RECYCLE:
                if (smoke_) {
                    set(ID_STATUS, sysclean::i18n::Text(L"冒烟模式：已模拟打开回收站"));
                } else {
                    ShellExecuteW(hwnd, L"open", L"shell:RecycleBinFolder", nullptr, nullptr, SW_SHOWNORMAL);
                    set(ID_STATUS, sysclean::i18n::Text(L"已打开系统回收站"));
                }
                break;
            case ID_HIST_CLEAR:
                ClearHistoryAction();
                break;
            case ID_HIST_COPY:
                CopySelectedHistoryTarget();
                break;

            case ID_BKP_OPENDIR:
                OpenBackupDirAction();
                break;
            case ID_BKP_INSPECT:
                InspectSelectedBackupAsync();
                break;
            case ID_BKP_REFRESH:
                if (smoke_) set(ID_STATUS, sysclean::i18n::Text(L"冒烟模式：不扫描真实备份目录"));
                else ReloadBackupsAsync();
                break;
            case ID_BKP_MODE_INFO: SetBackupMode(0); break;
            case ID_BKP_MODE_KEYS: SetBackupMode(1); break;
            case ID_BKP_MODE_RAW: SetBackupMode(2); break;
            case ID_BKP_IMPORT:
                ImportSelectedBackupAction();
                break;
            case ID_BKP_DELETE:
                DeleteSelectedBackupAction();
                break;
            case ID_BKP_COPY:
                CopySelectedBackupPath();
                break;
            default: break;
        }
    }

    void notify(NMHDR* nm) override {
        if (!nm || updating_) return;
        if (nm->code == LVN_ITEMCHANGED) {
            auto* lv = reinterpret_cast<NMLISTVIEW*>(nm);
            if (!(lv->uChanged & LVIF_STATE) || !(lv->uNewState & LVIS_SELECTED) || (lv->uOldState & LVIS_SELECTED)) return;
            if (nm->idFrom == ID_HIST_LIST) {
                vm_.selectedHistoryIdx = lv->iItem;
                set(ID_HIST_DETAIL, ToCrLf(vm_.BuildHistoryDetails(lv->iItem)));
                UpdateHistoryActionState();
            } else if (nm->idFrom == ID_BKP_LIST) {
                vm_.selectedBackupIdx = lv->iItem;
                RenderBackupDetails();
            }
            return;
        }
        if (nm->code == LVN_COLUMNCLICK) {
            auto* lv = reinterpret_cast<NMLISTVIEW*>(nm);
            if (nm->idFrom == ID_HIST_LIST) {
                const bool asc = (vm_.histSortCol == lv->iSubItem) ? !vm_.histSortAsc : (lv->iSubItem != 0 && lv->iSubItem != 4 && lv->iSubItem != 5 && lv->iSubItem != 6);
                vm_.SortFilteredRecords(lv->iSubItem, asc, true);
                RenderHistoryRows();
            } else if (nm->idFrom == ID_BKP_LIST) {
                const bool asc = (vm_.bkpSortCol == lv->iSubItem) ? !vm_.bkpSortAsc : (lv->iSubItem != 1 && lv->iSubItem != 2 && lv->iSubItem != 3);
                vm_.SortBackups(lv->iSubItem, asc, true);
                RenderBackups();
            }
            return;
        }
        if (nm->code == NM_DBLCLK && nm->idFrom == ID_BKP_LIST) {
            InspectSelectedBackupAsync();
            return;
        }
        if (nm->code == LVN_KEYDOWN) {
            auto* kd = reinterpret_cast<NMLVKEYDOWN*>(nm);
            const bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
            if (ctrl && kd->wVKey == 'C') {
                if (nm->idFrom == ID_HIST_LIST) CopySelectedHistoryTarget();
                else if (nm->idFrom == ID_BKP_LIST) CopySelectedBackupPath();
            } else if (ctrl && kd->wVKey == 'F' && vm_.activeView == 0) {
                SetFocus(ctl(ID_HIST_SEARCH));
                SendMessageW(ctl(ID_HIST_SEARCH), EM_SETSEL, 0, -1);
            } else if (kd->wVKey == VK_F5 && !busy()) {
                if (vm_.activeView == 0) command(ID_HIST_REFRESH, BN_CLICKED);
                else command(ID_BKP_REFRESH, BN_CLICKED);
            }
            return;
        }
        if (nm->code == NM_RCLICK) {
            if (nm->idFrom == ID_HIST_LIST) ShowHistoryContextMenu();
            else if (nm->idFrom == ID_BKP_LIST) ShowBackupContextMenu();
            return;
        }
    }

    void onLayout() override {
        fitListColumns(ctl(ID_HIST_LIST));
        fitListColumns(ctl(ID_BKP_LIST));
    }

    void onAsyncFailed() override {
        SetActionsEnabled(true);
        set(ID_STATUS, sysclean::i18n::Text(L"后台操作失败，请检查文件和可用资源。"));
    }

    bool message(UINT msg, WPARAM wp, LPARAM lp, LRESULT& res) override {
        if (msg == WM_NOTIFY && lp) {
            auto* nm = reinterpret_cast<NMHDR*>(lp);
            if (nm->code == NM_CUSTOMDRAW && (nm->idFrom == ID_HIST_LIST || nm->idFrom == ID_BKP_LIST)) {
                res = HandleListCustomDraw(static_cast<int>(nm->idFrom), reinterpret_cast<NMLVCUSTOMDRAW*>(lp));
                return true;
            }
        }
        if (msg == kMsgImportConfirm) {
            std::shared_ptr<ImportConfirmPacket> pkt;
            {
                std::lock_guard<std::mutex> lk(importConfirmMu_);
                pkt = activeImportConfirm_;
            }
            if (!pkt || pkt->cancelled.load()) {
                res = 0;
                return true;
            }
            std::wstring title;
            std::wstring body;
            UINT flags = MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2;
            {
                std::lock_guard<std::mutex> lk(pkt->mu);
                if (pkt->cancelled.load() || !pkt->req || !pkt->req->info) {
                    pkt->accepted.store(false);
                    pkt->done.store(true);
                    if (pkt->ev) SetEvent(pkt->ev);
                    res = 0;
                    return true;
                }
                pkt->started.store(true);
                BuildImportConfirmDialog(pkt->req, body, title, flags);
            }
            const bool accepted = sysclean::i18n::LocalizedMessageBox(hwnd, body.c_str(), title.c_str(), flags) == IDYES;
            pkt->accepted.store(accepted);
            pkt->done.store(true);
            if (pkt->ev) SetEvent(pkt->ev);
            res = accepted ? 1 : 0;
            return true;
        }
        if (msg == WM_CLOSE && busy()) {
            cancel = true;
            set(ID_STATUS, sysclean::i18n::Text(L"后台任务正在进行中，请等待当前操作完成后关闭窗口..."));
            res = 0;
            return true;
        }
        return false;
    }

private:
    bool smoke_ = false;
    bool backupsLoaded_ = false;
    bool updating_ = false;
    std::wstring historyDir_;
    std::wstring backupDir_;
    std::vector<int> histColWidths_;
    std::vector<int> bkpColWidths_;
    HistoryViewModel vm_;
    std::mutex importConfirmMu_;
    std::shared_ptr<ImportConfirmPacket> activeImportConfirm_;

    void SetGroupVisible(const std::initializer_list<int>& ids, bool visible) {
        int cmd = visible ? SW_SHOW : SW_HIDE;
        for (int id : ids) {
            if (HWND h = ctl(id)) ShowWindow(h, cmd);
        }
    }

    void SetActionsEnabled(bool enabled) {
        const int ids[] = {
            ID_HIST_REFRESH, ID_HIST_EXPORT, ID_HIST_CLEAR, ID_HIST_RESET,
            ID_BKP_REFRESH, ID_BKP_INSPECT, ID_BKP_IMPORT, ID_BKP_DELETE, ID_BKP_OPENDIR
        };
        for (int id : ids) {
            if (HWND h = ctl(id)) EnableWindow(h, enabled ? TRUE : FALSE);
        }
        UpdateHistoryActionState();
        UpdateBackupActionState();
    }

    void UpdateHistoryActionState() {
        const bool hasSel = vm_.selectedHistoryIdx >= 0 &&
                            vm_.selectedHistoryIdx < static_cast<int>(vm_.filteredRecords.size());
        if (HWND h = ctl(ID_HIST_COPY)) EnableWindow(h, hasSel ? TRUE : FALSE);
        highlight(ID_HIST_RESET, vm_.ActiveFilterCount() > 0);
    }

    void UpdateBackupActionState() {
        bool canAct = !busy() && vm_.selectedBackupIdx >= 0 &&
                      vm_.selectedBackupIdx < static_cast<int>(vm_.backups.size());
        bool hasSel = vm_.selectedBackupIdx >= 0 &&
                      vm_.selectedBackupIdx < static_cast<int>(vm_.backups.size());
        bool canImport = canAct && HistoryViewModel::CanImportBackup(vm_.backups[static_cast<size_t>(vm_.selectedBackupIdx)]);
        if (HWND h = ctl(ID_BKP_IMPORT)) EnableWindow(h, canImport ? TRUE : FALSE);
        if (HWND h = ctl(ID_BKP_DELETE)) EnableWindow(h, canAct ? TRUE : FALSE);
        if (HWND h = ctl(ID_BKP_INSPECT)) EnableWindow(h, canAct ? TRUE : FALSE);
        if (HWND h = ctl(ID_BKP_COPY)) EnableWindow(h, hasSel ? TRUE : FALSE);
    }

    void CopyAndReport(const std::wstring& value) {
        if (value.empty()) {
            set(ID_STATUS, sysclean::i18n::Text(L"当前没有可复制内容。"));
            return;
        }
        if (CopyTextToClipboard(hwnd, value)) {
            set(ID_STATUS, sysclean::i18n::Text(L"已复制: ") + value);
        }
    }

    void CopySelectedHistoryTarget() {
        if (vm_.selectedHistoryIdx < 0 || vm_.selectedHistoryIdx >= static_cast<int>(vm_.filteredRecords.size())) return;
        const auto& r = vm_.filteredRecords[static_cast<size_t>(vm_.selectedHistoryIdx)];
        CopyAndReport(!r.target.empty() ? r.target : r.id);
    }

    void CopySelectedBackupPath() {
        if (vm_.selectedBackupIdx < 0 || vm_.selectedBackupIdx >= static_cast<int>(vm_.backups.size())) return;
        CopyAndReport(vm_.backups[static_cast<size_t>(vm_.selectedBackupIdx)].filePath);
    }

    void ShowHistoryContextMenu() {
        const bool hasSel = vm_.selectedHistoryIdx >= 0 && vm_.selectedHistoryIdx < static_cast<int>(vm_.filteredRecords.size());
        const bool hasBkp = hasSel && !vm_.filteredRecords[static_cast<size_t>(vm_.selectedHistoryIdx)].backupFile.empty();
        std::vector<PopupItem> items = {
            {sysclean::i18n::Text(L"复制目标对象"), CMD_HIST_COPY_TARGET, hasSel, false, false},
            {sysclean::i18n::Text(L"复制记录 ID"), CMD_HIST_COPY_ID, hasSel, false, false},
            {sysclean::i18n::Text(L"复制备份文件名"), CMD_HIST_COPY_BACKUP, hasBkp, false, false},
            {L"", 0, false, true, false},
            {sysclean::i18n::Text(L"恢复默认列宽"), CMD_HIST_RESET_COLS, true, false, false}
        };
        POINT pt{};
        GetCursorPos(&pt);
        const UINT cmd = popupMenu(items, pt);
        if (cmd == CMD_HIST_RESET_COLS) {
            ResetListColumnWidths(ctl(ID_HIST_LIST), histColWidths_, dpi);
            fitListColumns(ctl(ID_HIST_LIST), -1, true);
            return;
        }
        if (!hasSel) return;
        const auto& r = vm_.filteredRecords[static_cast<size_t>(vm_.selectedHistoryIdx)];
        if (cmd == CMD_HIST_COPY_TARGET) CopyAndReport(r.target);
        else if (cmd == CMD_HIST_COPY_ID) CopyAndReport(r.id);
        else if (cmd == CMD_HIST_COPY_BACKUP) CopyAndReport(r.backupFile);
    }

    void ShowBackupContextMenu() {
        const bool hasSel = vm_.selectedBackupIdx >= 0 && vm_.selectedBackupIdx < static_cast<int>(vm_.backups.size());
        const bool hasSha = hasSel && !vm_.backups[static_cast<size_t>(vm_.selectedBackupIdx)].sha256Hex.empty();
        std::vector<PopupItem> items = {
            {sysclean::i18n::Text(L"检查"), CMD_BKP_INSPECT, !busy() && hasSel, false, false},
            {sysclean::i18n::Text(L"复制完整路径"), CMD_BKP_COPY_PATH, hasSel, false, false},
            {sysclean::i18n::Text(L"复制 SHA-256"), CMD_BKP_COPY_SHA, hasSha, false, false},
            {sysclean::i18n::Text(L"打开所在目录"), CMD_BKP_OPEN_DIR, hasSel, false, false},
            {L"", 0, false, true, false},
            {sysclean::i18n::Text(L"恢复默认列宽"), CMD_BKP_RESET_COLS, true, false, false}
        };
        POINT pt{};
        GetCursorPos(&pt);
        const UINT cmd = popupMenu(items, pt);
        if (cmd == CMD_BKP_RESET_COLS) {
            ResetListColumnWidths(ctl(ID_BKP_LIST), bkpColWidths_, dpi);
            fitListColumns(ctl(ID_BKP_LIST), -1, true);
            return;
        }
        if (!hasSel) return;
        const auto& b = vm_.backups[static_cast<size_t>(vm_.selectedBackupIdx)];
        if (cmd == CMD_BKP_INSPECT) InspectSelectedBackupAsync();
        else if (cmd == CMD_BKP_COPY_PATH) CopyAndReport(b.filePath);
        else if (cmd == CMD_BKP_COPY_SHA) CopyAndReport(b.sha256Hex);
        else if (cmd == CMD_BKP_OPEN_DIR) OpenBackupDirAction();
    }

    LRESULT HandleListCustomDraw(int idFrom, NMLVCUSTOMDRAW* cd) const {
        if (!cd) return CDRF_DODEFAULT;
        if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
        if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) return CDRF_NOTIFYSUBITEMDRAW;
        if (cd->nmcd.dwDrawStage != (CDDS_ITEMPREPAINT | CDDS_SUBITEM)) return CDRF_DODEFAULT;
        const Palette& pal = palette();
        const size_t i = static_cast<size_t>(cd->nmcd.dwItemSpec);
        cd->clrTextBk = pal.cardBg.ToColorRef();
        cd->clrText = pal.textPrimary.ToColorRef();
        if (idFrom == ID_HIST_LIST && i < vm_.filteredRecords.size()) {
            if (cd->iSubItem == 3) {
                const auto& st = vm_.filteredRecords[i].status;
                if (IsFailureStatus(st) || IsCanceledStatus(st)) cd->clrText = pal.danger.ToColorRef();
                else if (IsPartialStatus(st)) cd->clrText = pal.moderate.ToColorRef();
                else if (IsSuccessStatus(st)) cd->clrText = pal.safe.ToColorRef();
            } else if (cd->iSubItem == 8) {
                cd->clrText = pal.textSecondary.ToColorRef();
            }
        } else if (idFrom == ID_BKP_LIST && i < vm_.backups.size()) {
            const auto& b = vm_.backups[i];
            if (cd->iSubItem == 4) {
                if (!b.parseError.empty() || b.hasUnsafeDirectives || !b.isUtf16Le || !b.hasValidHeader)
                    cd->clrText = pal.danger.ToColorRef();
                else if (!b.trustedOrigin)
                    cd->clrText = pal.moderate.ToColorRef();
                else
                    cd->clrText = pal.safe.ToColorRef();
            } else if (cd->iSubItem == 5) {
                cd->clrText = pal.textSecondary.ToColorRef();
            }
        }
        return CDRF_NEWFONT;
    }

