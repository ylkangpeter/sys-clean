public:
    explicit SettingsWindow(bool smoke) : smoke_(smoke) {}
    SIZE designSize() const override {return {1000,648};}
    bool consumePolicyChanged() override {
        bool changed = policyModified_;
        policyModified_ = false;
        return changed;
    }
    void onLayout() override {
        if (ctl(kListProtect)) ResizeLists();
    }
    bool canLeave() override {
        if(!protectDirty_ && !ruleDirty_) return true;
        if(!confirm(sysclean::i18n::Text(L"有未保存的编辑。放弃更改并离开？"))) return false;
        if(protectDirty_) { ResetProtectEditor(); protectEditorVisible_=false; UpdateProtectKindControls(); }
        if(ruleDirty_ && rulesViewCreated_) { ResetRuleEditor(); ruleEditorVisible_=false; UpdateRuleVisibility(); }
        protectDirty_=ruleDirty_=false;
        return true;
    }

    void init() override {
        // Top mode switch bar
        button(kBtnTabProtect, sysclean::i18n::Text(L"白名单（保护项）"), 16, 12, 190, 32);
        button(kBtnTabRules, sysclean::i18n::Text(L"自定义清理规则"), 214, 12, 190, 32);
        label(kLblModeHint, L"", 418, 19, 566, 22);

        // --- View 1: 白名单 ---
        label(kLblSearch, sysclean::i18n::Text(L"搜索："), 16, 61, 58, 22);
        edit(kEdtSearch, L"", 76, 56, 280, 32);
        SendMessageW(ctl(kEdtSearch), EM_SETCUEBANNER, TRUE,
                     reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"搜索路径、类型、发行版或状态")));
        label(kLblProtectCount, sysclean::i18n::Text(L"共 0 项"), 368, 61, 300, 22);
        button(kBtnProtectNew, sysclean::i18n::Text(L"新建"), 688, 56, 84, 32);
        button(kBtnProtectToggle, sysclean::i18n::Text(L"启用/停用"), 780, 56, 112, 32);
        button(kBtnProtectDelete, sysclean::i18n::Text(L"删除"), 900, 56, 84, 32);

        list(kListProtect, 16, 98, 552, 484, {
            {sysclean::i18n::Text(L"状态"), 88},
            {sysclean::i18n::Text(L"类型"), 90},
            {sysclean::i18n::Text(L"路径 / 扩展名"), 260},
            {sysclean::i18n::Text(L"WSL 发行版"), 140}
        }, false, true, 2);

        // Initially hidden right-side Whitelist editor controls
        label(kLblProtectEditorTitle, sysclean::i18n::Text(L"新增保护项"), 584, 98, 400, 24, false);
        label(kLblKind, sysclean::i18n::Text(L"保护类型："), 584, 130, 400, 20, false);
        HWND cmb = add(kCmbKind, L"COMBOBOX", L"", 584, 152, 400, 160, WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL, false);
        SendMessageW(cmb, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"文件")));
        SendMessageW(cmb, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"目录")));
        SendMessageW(cmb, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"扩展名")));
        SendMessageW(cmb, CB_SETCURSEL, 0, 0);

        label(kLblPath, sysclean::i18n::Text(L"文件路径："), 584, 194, 400, 20, false);
        edit(kEdtPath, L"", 584, 216, 280, 34, false);
        button(kBtnBrowseFile, sysclean::i18n::Text(L"浏览文件"), 872, 216, 112, 34, false);
        button(kBtnBrowseDir, sysclean::i18n::Text(L"浏览目录"), 872, 216, 112, 34, false);

        label(kLblDistro, sysclean::i18n::Text(L"WSL 发行版（可选）："), 584, 266, 400, 20, false);
        edit(kEdtDistro, L"", 584, 288, 400, 34, false);
        SendMessageW(ctl(kEdtDistro), EM_SETCUEBANNER, TRUE,
                     reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"示例：Ubuntu（可选）")));
        add(kChkProtectEnabled, L"BUTTON", sysclean::i18n::Text(L"启用此保护"), 584, 336, 240, 24, WS_TABSTOP | BS_AUTOCHECKBOX, false);
        SendMessageW(ctl(kChkProtectEnabled), BM_SETCHECK, BST_CHECKED, 0);

        label(kLblProtectTip, sysclean::i18n::Text(L"提示：文件/目录需为绝对路径（WSL 项可填 / 开头路径）；扩展名示例：.log 或 log。"), 584, 372, 400, 68, false);
        button(kBtnProtectSave, sysclean::i18n::Text(L"保存保护项"), 584, 456, 194, 34, false);
        button(kBtnProtectCancel, sysclean::i18n::Text(L"取消编辑"), 790, 456, 194, 34, false);
        label(kLblProtectMsg, L"", 584, 502, 400, 76, false);

        // --- Footer ---
        label(kLblStatus, sysclean::i18n::Text(L"就绪。"), 16, 602, isEmbedded() ? 968 : 864, 24);
        button(kBtnClose, sysclean::i18n::Text(L"关闭"), 892, 598, 92, 32, !isEmbedded());

        // Load policy safely (skip disk I/O in smoke mode)
        if (!smoke_) {
            LoadPolicy(false);
        } else {
            set(kLblStatus, sysclean::i18n::Text(L"烟雾检查模式：已跳过磁盘读写、预览扫描与清理操作。"));
        }

        RefreshProtectList();
        ResetProtectEditor();
        anchor({kListProtect}, 0, 0, 0, 1);
        anchor({kLblModeHint, kLblProtectCount}, 0, 0, 1, 0);
        anchor({kBtnProtectNew, kBtnProtectToggle, kBtnProtectDelete}, 1, 0, 0, 0);
        anchor({kLblProtectEditorTitle, kLblKind, kCmbKind, kLblDistro, kEdtDistro, kChkProtectEnabled,
                kLblPath, kEdtPath, kLblProtectTip, kLblProtectMsg, kBtnBrowseFile, kBtnBrowseDir, kBtnProtectSave, kBtnProtectCancel}, 1, 0, 0, 0);
        anchor({kLblStatus}, 0, 1, 1, 0);
        anchor({kBtnClose}, 1, 1, 0, 0);
        highlight(kBtnProtectSave);
        SwitchView(0);
    }

    void EnsureRulesViewCreated() {
        if (rulesViewCreated_) return;
        rulesViewCreated_ = true;

        // --- View 2: 自定义规则 (lazily created on first SwitchView(1)) ---
        label(kLblRuleCount, sysclean::i18n::Text(L"共 0 条规则（不会自动运行）"), 16, 61, 450, 22, false);
        button(kBtnRuleNew, sysclean::i18n::Text(L"新建"), 488, 56, 80, 32, false);
        button(kBtnRuleDup, sysclean::i18n::Text(L"复制"), 576, 56, 80, 32, false);
        button(kBtnRuleToggle, sysclean::i18n::Text(L"启用/停用"), 664, 56, 112, 32, false);
        button(kBtnRuleDelete, sysclean::i18n::Text(L"删除"), 784, 56, 80, 32, false);
        button(kBtnRuleReload, sysclean::i18n::Text(L"重载"), 872, 56, 112, 32, false);

        list(kListRules, 16, 98, 968, 484, {
            {sysclean::i18n::Text(L"状态"), 80},
            {sysclean::i18n::Text(L"规则名称"), 172},
            {sysclean::i18n::Text(L"根目录"), 336},
            {sysclean::i18n::Text(L"包含"), 110},
            {sysclean::i18n::Text(L"排除"), 100},
            {sysclean::i18n::Text(L"条件"), 160}
        }, false, false, 2);

        // Rule editor header (shared by Stage 0 and Stage 1)
        button(kBtnRuleBack, sysclean::i18n::Text(L"返回规则列表"), 16, 56, 148, 32, false);
        label(kLblRuleSteps, sysclean::i18n::Text(L"① 设置条件（当前）  →  ② 预览匹配文件  →  ③ 保存"), 178, 62, 806, 22, false);

        // Rule editor Stage 0: Conditions
        label(kLblRuleName, sysclean::i18n::Text(L"规则名称："), 16, 108, 280, 20, false);
        edit(kEdtRuleName, L"", 16, 130, 280, 34, false);
        label(kLblRuleRoot, sysclean::i18n::Text(L"根目录："), 312, 108, 544, 20, false);
        edit(kEdtRuleRoot, L"", 312, 130, 552, 34, false);
        button(kBtnRuleBrowse, sysclean::i18n::Text(L"浏览目录"), 872, 130, 112, 34, false);

        label(kLblRuleInc, sysclean::i18n::Text(L"包含通配："), 16, 180, 260, 20, false);
        edit(kEdtRuleInc, L"*", 16, 202, 260, 34, false);
        label(kLblRuleExc, sysclean::i18n::Text(L"排除通配："), 292, 180, 260, 20, false);
        edit(kEdtRuleExc, L"", 292, 202, 260, 34, false);
        SendMessageW(ctl(kEdtRuleExc), EM_SETCUEBANNER, TRUE,
                     reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"示例：archive*")));
        label(kLblRuleDays, sysclean::i18n::Text(L"天数>="), 568, 180, 160, 20, false);
        edit(kEdtRuleDays, L"30", 568, 202, 160, 34, false);
        label(kLblRuleMin, sysclean::i18n::Text(L"大小>="), 744, 180, 240, 20, false);
        edit(kEdtRuleMin, L"0", 744, 202, 240, 34, false);
        SendMessageW(ctl(kEdtRuleMin), EM_SETCUEBANNER, TRUE,
                     reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"示例：0 / 512KB / 10MB")));

        add(kChkRuleRecursive, L"BUTTON", sysclean::i18n::Text(L"递归子目录"), 16, 256, 168, 24, WS_TABSTOP | BS_AUTOCHECKBOX, false);
        SendMessageW(ctl(kChkRuleRecursive), BM_SETCHECK, BST_CHECKED, 0);
        add(kChkRuleEnabled, L"BUTTON", sysclean::i18n::Text(L"启用规则"), 196, 256, 132, 24, WS_TABSTOP | BS_AUTOCHECKBOX, false);
        SendMessageW(ctl(kChkRuleEnabled), BM_SETCHECK, BST_CHECKED, 0);
        label(kLblRuleHint, sysclean::i18n::Text(L"修改匹配条件后须重新预览方可保存。"), 16, 294, 720, 32, false);
        button(kBtnRulePreview, sysclean::i18n::Text(L"预览匹配文件"), 824, 252, 160, 36, false);

        // Rule editor Stage 1: Preview & Save
        button(kBtnRuleConditions, sysclean::i18n::Text(L"修改条件"), 16, 98, 140, 32, false);
        label(kLblRuleConditionsSummary, L"", 168, 104, 816, 22, false);
        label(kLblPreviewSummary, FormatPreviewSummaryText({}, false), 16, 142, 636, 22, false);
        button(kBtnPrevClear, sysclean::i18n::Text(L"清空勾选"), 660, 136, 112, 32, false);
        button(kBtnPrevExec, sysclean::i18n::Text(L"移入回收站（已选 0）"), 780, 136, 204, 32, false);

        list(kListPreview, 16, 176, 968, 360, {
            {sysclean::i18n::Text(L"文件路径"), 420},
            {sysclean::i18n::Text(L"状态"), 88},
            {sysclean::i18n::Text(L"大小"), 96},
            {sysclean::i18n::Text(L"修改时间"), 152},
            {sysclean::i18n::Text(L"校验 / 跳过原因"), 200}
        }, true, false, 0);
        button(kBtnRuleCancel, sysclean::i18n::Text(L"取消预览"), 656, 548, 112, 34, false);
        button(kBtnRuleSave, sysclean::i18n::Text(L"保存规则（需预览）"), 776, 548, 208, 34, false);

        EnableWindow(ctl(kBtnRuleCancel), FALSE);
        EnableWindow(ctl(kBtnRuleSave), FALSE);
        EnableWindow(ctl(kBtnPrevExec), FALSE);

        anchor({kListRules, kListPreview}, 0, 0, 1, 1);
        anchor({kLblRuleCount, kLblRuleSteps, kLblRuleConditionsSummary, kLblPreviewSummary, kLblRuleHint, kEdtRuleRoot}, 0, 0, 1, 0);
        anchor({kBtnRuleNew, kBtnRuleDup, kBtnRuleToggle, kBtnRuleDelete, kBtnRuleReload,
                kBtnRuleBrowse, kBtnRulePreview, kBtnPrevClear, kBtnPrevExec}, 1, 0, 0, 0);
        anchor({kBtnRuleSave, kBtnRuleCancel}, 1, 1, 0, 0);
        highlight(kBtnRulePreview);

        RefreshRuleList();
        ResetRuleEditor();
        // Position the newly created controls to match current client size and scroll offset.
        SendMessageW(hwnd, WM_SIZE, SIZE_RESTORED, 0);
    }

    void onAsyncFailed() override {
        UpdateBusyState(false);
        set(kLblStatus, sysclean::i18n::Text(L"后台操作失败，请检查文件和可用资源。"));
    }

    void command(int id, int code) override {
        if (updatingUi_) return;
        if ((code==EN_CHANGE && (id==kEdtPath || id==kEdtDistro)) ||
            (code==CBN_SELCHANGE && id==kCmbKind) || (code==BN_CLICKED && id==kChkProtectEnabled)) protectDirty_=true;
        if ((code==EN_CHANGE && (id==kEdtRuleName || id==kEdtRuleRoot || id==kEdtRuleInc || id==kEdtRuleExc || id==kEdtRuleDays || id==kEdtRuleMin)) ||
            (code==BN_CLICKED && (id==kChkRuleRecursive || id==kChkRuleEnabled))) ruleDirty_=true;

        switch (id) {
            case kBtnTabProtect:
                if(activeView_!=0 && !canLeave()) return;
                SwitchView(0);
                return;
            case kBtnTabRules:
                if(activeView_!=1 && !canLeave()) return;
                SwitchView(1);
                return;
            case kBtnClose:
                if (busy()) {
                    cancel.store(true);
                    set(kLblStatus, sysclean::i18n::Text(L"正在取消后台任务，请稍候..."));
                    return;
                }
                if(isEmbedded()) PostMessageW(GetParent(hwnd), WM_APP+650, 0, 0);
                else PostMessageW(hwnd, WM_CLOSE, 0, 0);
                return;

            // --- Protection view ---
            case kEdtSearch:
                if (code == EN_CHANGE) RefreshProtectList();
                return;
            case kBtnProtectNew:
                if(!canLeave()) return;
                ResetProtectEditor();
                protectEditorVisible_=true;
                UpdateProtectKindControls();
                SetFocus(ctl(kEdtPath));
                return;
            case kBtnProtectToggle:
                if(!canLeave()) return;
                ToggleSelectedProtection();
                return;
            case kBtnProtectDelete:
                if(!canLeave()) return;
                DeleteSelectedProtection();
                return;
            case kCmbKind:
                if (code == CBN_SELCHANGE) UpdateProtectKindControls();
                return;
            case kBtnBrowseFile: {
                if (busy()) return;
                std::wstring chosen = BrowseSingleFile(hwnd);
                if (!chosen.empty()) {
                    ScopedFlag guard(updatingUi_);
                    SendMessageW(ctl(kCmbKind), CB_SETCURSEL, 0, 0);
                    set(kEdtPath, chosen);
                    protectDirty_=true;
                    UpdateProtectKindControls();
                }
                return;
            }
            case kBtnBrowseDir: {
                if (busy()) return;
                std::wstring chosen = folder();
                if (!chosen.empty()) {
                    ScopedFlag guard(updatingUi_);
                    SendMessageW(ctl(kCmbKind), CB_SETCURSEL, 1, 0);
                    set(kEdtPath, chosen);
                    protectDirty_=true;
                    UpdateProtectKindControls();
                }
                return;
            }
            case kBtnProtectSave:
                SaveProtectionFromEditor();
                return;
            case kBtnProtectCancel:
                if(!canLeave()) return;
                ResetProtectEditor(); protectEditorVisible_=false; UpdateProtectKindControls();
                return;

            // --- Rules view ---
            case kBtnRuleNew:
                if (busy()) return;
                ResetRuleEditor();
                ruleEditorVisible_=true; ruleStage_=0; UpdateRuleVisibility();
                SetFocus(ctl(kEdtRuleName));
                return;
            case kBtnRuleBack:
                if(busy() || !canLeave()) return;
                ruleEditorVisible_=false; UpdateRuleVisibility(); return;
            case kBtnRuleConditions:
                if(!busy()) {ruleStage_=0; UpdateRuleVisibility();}
                return;
            case kBtnRuleDup:
                if (busy()) return;
                DuplicateSelectedRule();
                return;
            case kBtnRuleToggle:
                if (busy()) return;
                ToggleSelectedRule();
                return;
            case kBtnRuleDelete:
                if (busy()) return;
                DeleteSelectedRule();
                return;
            case kBtnRuleReload:
                if (busy()) return;
                if (smoke_) {
                    set(kLblStatus, sysclean::i18n::Text(L"烟雾检查模式：已跳过重载。"));
                    return;
                }
                LoadPolicy(true);
                RefreshProtectList();
                RefreshRuleList();
                InvalidatePreview(sysclean::i18n::Text(L"已重新加载策略配置，请重新预览匹配文件。"));
                return;
            case kBtnRuleBrowse: {
                if (busy()) return;
                std::wstring chosen = folder();
                if (!chosen.empty()) {
                    ScopedFlag guard(updatingUi_);
                    set(kEdtRuleRoot, chosen);
                    ruleDirty_=true;
                    OnRuleMatchFieldChanged();
                }
                return;
            }
            case kEdtRuleRoot:
            case kEdtRuleInc:
            case kEdtRuleExc:
            case kEdtRuleDays:
            case kEdtRuleMin:
                if (code == EN_CHANGE) OnRuleMatchFieldChanged();
                return;
            case kChkRuleRecursive:
                if (code == BN_CLICKED) OnRuleMatchFieldChanged();
                return;
            case kBtnRulePreview:
                StartRulePreview();
                return;
            case kBtnRuleCancel:
                if (busy()) {
                    cancel.store(true);
                    set(kLblStatus, sysclean::i18n::Text(L"正在取消后台操作..."));
                }
                return;
            case kBtnRuleSave:
                SaveRuleFromEditor();
                return;
            case kBtnPrevClear:
                ClearPreviewChecks();
                return;
            case kBtnPrevExec:
                ExecuteCheckedPreviewItems();
                return;
            default:
                break;
        }
    }

    bool message(UINT msg,WPARAM,LPARAM lp,LRESULT& result) override {
        if(msg==WM_NOTIFY && lp && !updatingUi_) {
            auto* nm=reinterpret_cast<NMHDR*>(lp);
            if(nm->idFrom==kListProtect && nm->code==LVN_ITEMCHANGING && protectDirty_) {
                auto* change=reinterpret_cast<NMLISTVIEW*>(nm);
                if((change->uChanged&LVIF_STATE) && (change->uNewState&LVIS_SELECTED) &&
                   !(change->uOldState&LVIS_SELECTED) && change->iItem>=0 &&
                   change->iItem<static_cast<int>(filteredProtectIdx_.size()) &&
                   static_cast<int>(filteredProtectIdx_[change->iItem])!=editingProtectIdx_ && !canLeave()) {
                    result=TRUE; return true;
                }
            }
        }
        return false;
    }

    void notify(NMHDR* nm) override {
        if (!nm || updatingUi_) return;

        if (nm->idFrom == kListProtect && nm->code == LVN_ITEMCHANGED) {
            auto* lvn = reinterpret_cast<NMLISTVIEW*>(nm);
            if ((lvn->uChanged & LVIF_STATE) &&
                (lvn->uNewState & LVIS_SELECTED) &&
                !(lvn->uOldState & LVIS_SELECTED) &&
                lvn->iItem >= 0 && lvn->iItem < static_cast<int>(filteredProtectIdx_.size())) {
                size_t idx=filteredProtectIdx_[static_cast<size_t>(lvn->iItem)];
                if(!protectDirty_ || static_cast<int>(idx)!=editingProtectIdx_) LoadProtectEditor(idx);
            }
            return;
        }

        if (nm->idFrom == kListRules && nm->code == NM_DBLCLK) {
            auto* item = reinterpret_cast<NMITEMACTIVATE*>(nm);
            if (!busy() && item->iItem >= 0 && item->iItem < static_cast<int>(policy_.rules.size()))
                LoadRuleEditor(static_cast<size_t>(item->iItem));
            return;
        }
        if (nm->idFrom == kListRules && nm->code == LVN_KEYDOWN) {
            auto* key=reinterpret_cast<NMLVKEYDOWN*>(nm);
            int index=selected(kListRules);
            if(key->wVKey==VK_RETURN && !busy() && index>=0 && index<static_cast<int>(policy_.rules.size()))
                LoadRuleEditor(static_cast<size_t>(index));
            return;
        }

        if (nm->idFrom == kListPreview && nm->code == LVN_ITEMCHANGED) {
            auto* lvn = reinterpret_cast<NMLISTVIEW*>(nm);
            if ((lvn->uChanged & LVIF_STATE) &&
                ((lvn->uNewState ^ lvn->uOldState) & LVIS_STATEIMAGEMASK) &&
                lvn->iItem >= 0 && lvn->iItem < static_cast<int>(previewRows_.size())) {
                bool wantChecked = ((lvn->uNewState & LVIS_STATEIMAGEMASK) >> 12) == 2;
                size_t idx = static_cast<size_t>(lvn->iItem);
                if (wantChecked && !CanCheckPreviewRow(previewRows_[idx])) {
                    ScopedFlag guard(updatingUi_);
                    ListView_SetCheckState(ctl(kListPreview), lvn->iItem, FALSE);
                    previewRows_[idx].checked = false;
                    set(kLblStatus, sysclean::i18n::Text(L"该项不可勾选：") + previewRows_[idx].skipReason);
                } else {
                    previewRows_[idx].checked = wantChecked;
                }
                UpdatePreviewSummaryAndButtons();
            }
            return;
        }
    }

private:
    void ResizeLists() {
        ResizeProtectList();
        fitListColumns(ctl(kListRules), 2);
        fitListColumns(ctl(kListPreview), 0);
    }

    void ResizeProtectList() {
        HWND list = ctl(kListProtect);
        if (!list) return;
        RECT client{};
        GetClientRect(hwnd, &client);
        int cw = isEmbedded() ? (std::max)(px(1000), static_cast<int>(client.right))
                              : (std::max)(px(640), static_cast<int>(client.right));
        int scrollX = isEmbedded() ? GetScrollPos(hwnd, SB_HORZ) : 0;
        int scrollY = isEmbedded() ? GetScrollPos(hwnd, SB_VERT) : 0;
        int pad = px(16);
        int editorW = px(400);
        int gap = px(16);
        int top = px(98);
        RECT cur{};
        GetWindowRect(list, &cur);
        MapWindowPoints(nullptr, hwnd, reinterpret_cast<POINT*>(&cur), 2);
        int h = (std::max)(px(180), static_cast<int>(cur.bottom - cur.top));
        // Editor is right-anchored with left edge at (cw - 416) px
        int w = protectEditorVisible_ ? (std::max)(px(240), cw - pad - px(416) - gap)
                                      : (std::max)(px(240), cw - pad * 2);
        MoveWindow(list, pad - scrollX, top - scrollY, w, h, TRUE);
        fitListColumns(list, 2);

        // Match path edit width to whether a browse button is visible
        HWND edt = ctl(kEdtPath);
        if (edt) {
            int sel = static_cast<int>(SendMessageW(ctl(kCmbKind), CB_GETCURSEL, 0, 0));
            RECT er{}; GetWindowRect(edt, &er);
            MapWindowPoints(nullptr, hwnd, reinterpret_cast<POINT*>(&er), 2);
            int targetW = (sel == 2) ? editorW : px(280);
            MoveWindow(edt, er.left, er.top, targetW, er.bottom - er.top, TRUE);
        }
    }
    bool protectDirty_=false, ruleDirty_=false;
    bool protectEditorVisible_=false;
    bool ruleEditorVisible_=false;
    bool rulesViewCreated_=false;
    bool policyModified_=false;
    int ruleStage_=0;
    bool smoke_ = false;
    int activeView_ = 0;
    bool updatingUi_ = false;


    ProtectionPolicy policy_;
    std::vector<size_t> filteredProtectIdx_;
    int editingProtectIdx_ = -1;

    int editingRuleIdx_ = -1;
    bool ruleIsNewOrDup_ = true;

    // Preview state
    std::vector<PreviewRow> previewRows_;
    bool hasPreview_ = false;
    std::wstring previewFingerprint_;
    CustomRule previewRuleSnapshot_;
    uint64_t previewCreatedUnix_ = 0;

    // Async transfer buffers (written ONLY by worker before completion signal, read ONLY by UI in done())
    std::vector<PreviewRow> pendingPreviewRows_;
    std::wstring pendingPreviewErr_;
    std::wstring pendingPreviewFp_;
    CustomRule pendingPreviewRule_;
    bool pendingPreviewCancelled_ = false;
    bool pendingPreviewRuleValid_ = false;

    CleanReport pendingCleanReport_;
    size_t pendingRevalSkipped_ = 0;
    std::vector<std::wstring> pendingRevalNotes_;
    bool pendingCleanRan_ = false;
    bool pendingCleanCancelled_ = false;
    std::wstring pendingCleanErr_;

    void SwitchView(int view) {
        if (view == 1) EnsureRulesViewCreated();
        activeView_ = view;
        highlight(kBtnTabProtect, view == 0);
        highlight(kBtnTabRules, view == 1);
        bool showProtect = (view == 0);
        auto vis = [](HWND h, bool show) {
            if (h) ShowWindow(h, show ? SW_SHOW : SW_HIDE);
        };

        for (int id = kLblSearch; id <= kLblProtectMsg; ++id) vis(ctl(id), showProtect);
        if (rulesViewCreated_) {
            for (int id = kLblRuleCount; id <= kLblRuleConditionsSummary; ++id) vis(ctl(id), !showProtect);
        }
        if(showProtect) UpdateProtectKindControls();
        else UpdateRuleVisibility();

        if (showProtect) {
            set(kLblModeHint, sysclean::i18n::Text(L"保护项阻止自动和手动清理。"));
        } else {
            set(kLblModeHint, sysclean::i18n::Text(L"规则不会自动运行。"));
        }
        UpdateBusyState(busy());
        ResizeLists();
    }

    void UpdateRuleStepsAndConditions() {
        if (!ctl(kLblRuleSteps)) return;
        bool valid = IsCurrentEditorPreviewValid();
        if (ruleStage_ == 0) {
            set(kLblRuleSteps, sysclean::i18n::Text(L"① 设置条件（当前）  →  ② 预览匹配文件  →  ③ 保存"));
        } else if (valid) {
            set(kLblRuleSteps, sysclean::i18n::Text(L"① 设置条件  →  ② 预览匹配文件  →  ③ 保存（可保存）"));
        } else {
            set(kLblRuleSteps, sysclean::i18n::Text(L"① 设置条件  →  ② 预览匹配文件（当前）  →  ③ 保存"));
        }
        if (ctl(kLblRuleConditionsSummary)) {
            std::wstring name = Trim(text(kEdtRuleName));
            std::wstring inc = Trim(text(kEdtRuleInc));
            std::wstring exc = Trim(text(kEdtRuleExc));
            std::wstring days = Trim(text(kEdtRuleDays));
            std::wstring minSz = Trim(text(kEdtRuleMin));
            std::wstring parts;
            auto appendPart = [&parts](const std::wstring& piece) {
                if (!parts.empty()) parts += L"  ·  ";
                parts += piece;
            };
            if (!name.empty()) appendPart(std::wstring(sysclean::i18n::Text(L"编辑规则：")) + name);
            if (!inc.empty() && inc != L"*") appendPart(std::wstring(sysclean::i18n::Text(L"包含：")) + inc);
            if (!exc.empty()) appendPart(std::wstring(sysclean::i18n::Text(L"已排除 ")) + exc);
            if (!minSz.empty()) appendPart(std::wstring(sysclean::i18n::Text(L"最小大小 ")) + minSz);
            if (!days.empty()) appendPart(std::wstring(sysclean::i18n::Text(L"最小天数 ")) + days);
            set(kLblRuleConditionsSummary, parts);
        }
    }

    void UpdateRuleVisibility() {
        if (!rulesViewCreated_) return;
        bool rules=activeView_==1;
        for(int id=kLblRuleCount;id<=kListRules;++id) ShowWindow(ctl(id),rules && !ruleEditorVisible_?SW_SHOW:SW_HIDE);
        bool editing=rules && ruleEditorVisible_;
        for(int id : {kBtnRuleBack,kLblRuleSteps}) ShowWindow(ctl(id),editing?SW_SHOW:SW_HIDE);
        for(int id=kLblRuleName;id<=kBtnRulePreview;++id) ShowWindow(ctl(id),editing && ruleStage_==0?SW_SHOW:SW_HIDE);
        for(int id : {kBtnRuleCancel,kBtnRuleSave,kLblPreviewSummary,kBtnPrevClear,kListPreview,kBtnRuleConditions,kLblRuleConditionsSummary})
            ShowWindow(ctl(id),editing && ruleStage_==1?SW_SHOW:SW_HIDE);
        if(editing) {
            UpdateRuleStepsAndConditions();
            UpdatePreviewSummaryAndButtons();
            ResizeLists();
        }
    }

    void UpdateBusyState(bool isBusy) {
        EnableWindow(ctl(kBtnTabProtect), !isBusy);
        EnableWindow(ctl(kBtnTabRules), !isBusy);
        if (!rulesViewCreated_) return;
        EnableWindow(ctl(kBtnRulePreview), !isBusy);
        EnableWindow(ctl(kBtnRuleCancel), isBusy);
        EnableWindow(ctl(kBtnRuleNew), !isBusy);
        EnableWindow(ctl(kBtnRuleDup), !isBusy);
        EnableWindow(ctl(kBtnRuleToggle), !isBusy);
        EnableWindow(ctl(kBtnRuleDelete), !isBusy);
        EnableWindow(ctl(kBtnRuleReload), !isBusy);
        EnableWindow(ctl(kBtnRuleBrowse), !isBusy);
        EnableWindow(ctl(kBtnPrevClear), !isBusy && hasPreview_);
        if (isBusy) {
            EnableWindow(ctl(kBtnRuleSave), FALSE);
            EnableWindow(ctl(kBtnPrevExec), FALSE);
        } else {
            UpdateRuleSaveButton();
            UpdatePreviewSummaryAndButtons();
        }
    }

    void LoadPolicy(bool showMsg) {
        std::wstring err;
        ProtectionPolicy loaded;
        if (loaded.Load(err)) {
            policy_ = std::move(loaded);
            if (showMsg) set(kLblStatus, sysclean::i18n::Text(L"已重新加载策略配置。"));
        } else {
            if (err.empty()) err = sysclean::i18n::Text(L"未能加载策略配置，已使用当前空策略。");
            set(kLblStatus, err);
            if (showMsg && !smoke_) info(err);
        }
    }

    bool SavePolicyWithMessage(std::wstring& err) {
        if (smoke_) {
            err = sysclean::i18n::Text(L"烟雾检查模式：已跳过保存。");
            return false;
        }
        bool ok = policy_.Save(err);
        if (ok) policyModified_ = true;
        return ok;
    }

