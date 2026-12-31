    // -----------------------------------------------------------------------
    // Protection View
    // -----------------------------------------------------------------------

    void RefreshProtectList() {
        ScopedFlag guard(updatingUi_);
        std::wstring queryLower = ToLowerTrim(text(kEdtSearch));
        HWND lv = ctl(kListProtect);
        SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
        clear(kListProtect);
        filteredProtectIdx_.clear();

        size_t enabledTotal = 0;
        for (size_t i = 0; i < policy_.entries.size(); ++i) {
            const auto& e = policy_.entries[i];
            if (e.enabled) ++enabledTotal;
            if (!MatchesProtectionFilter(e, queryLower)) continue;
            filteredProtectIdx_.push_back(i);
            row(kListProtect, {
                e.enabled ? sysclean::i18n::Text(L"已启用") : sysclean::i18n::Text(L"已停用"),
                ProtectKindLabel(e.kind),
                e.path,
                e.distro.empty() ? sysclean::i18n::Text(L"Windows / 全局") : e.distro
            });
        }
        SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
        fitListColumns(lv, 2);
        InvalidateRect(lv, nullptr, FALSE);

        set(kLblProtectCount,
            sysclean::i18n::Text(L"显示 ") + FormatCount(filteredProtectIdx_.size()) + L" / " +
            FormatCount(policy_.entries.size()) + sysclean::i18n::Text(L" 项（已启用 ") +
            FormatCount(enabledTotal) + sysclean::i18n::Text(L" 项）"));
    }

    void UpdateProtectKindControls() {
        int sel = static_cast<int>(SendMessageW(ctl(kCmbKind), CB_GETCURSEL, 0, 0));
        bool showEditor = protectEditorVisible_ && activeView_ == 0;
        for(int id : {kLblProtectEditorTitle,kLblKind,kCmbKind,kChkProtectEnabled,kLblPath,kEdtPath,kLblProtectTip,kBtnProtectSave,kBtnProtectCancel,kLblProtectMsg})
            ShowWindow(ctl(id), showEditor ? SW_SHOW : SW_HIDE);
        bool showDistro = showEditor && (sel != 2 || !Trim(text(kEdtDistro)).empty());
        ShowWindow(ctl(kLblDistro), showDistro ? SW_SHOW : SW_HIDE);
        ShowWindow(ctl(kEdtDistro), showDistro ? SW_SHOW : SW_HIDE);
        ShowWindow(ctl(kBtnBrowseFile), showEditor && sel == 0 ? SW_SHOW : SW_HIDE);
        ShowWindow(ctl(kBtnBrowseDir), showEditor && sel == 1 ? SW_SHOW : SW_HIDE);
        if (sel == 1) {
            set(kLblPath, sysclean::i18n::Text(L"目录路径："));
            SendMessageW(ctl(kEdtPath), EM_SETCUEBANNER, TRUE,
                         reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"示例：D:\\Projects")));
        } else if (sel == 2) {
            set(kLblPath, sysclean::i18n::Text(L"扩展名："));
            SendMessageW(ctl(kEdtPath), EM_SETCUEBANNER, TRUE,
                         reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"示例：.log 或 log")));
        } else {
            set(kLblPath, sysclean::i18n::Text(L"文件路径："));
            SendMessageW(ctl(kEdtPath), EM_SETCUEBANNER, TRUE,
                         reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"示例：C:\\Keep\\file.txt")));
        }
        ResizeProtectList();
    }

    void ResetProtectEditor() {
        protectDirty_=false;
        ScopedFlag guard(updatingUi_);
        editingProtectIdx_ = -1;
        set(kLblProtectEditorTitle, sysclean::i18n::Text(L"新增保护项"));
        SendMessageW(ctl(kCmbKind), CB_SETCURSEL, 0, 0);
        set(kEdtPath, L"");
        set(kEdtDistro, L"");
        SendMessageW(ctl(kChkProtectEnabled), BM_SETCHECK, BST_CHECKED, 0);
        set(kLblProtectMsg, L"");
        UpdateProtectKindControls();
    }

    void LoadProtectEditor(size_t idx) {
        if (idx >= policy_.entries.size()) return;
        protectEditorVisible_=true;
        protectDirty_=false;
        ScopedFlag guard(updatingUi_);
        const auto& e = policy_.entries[idx];
        editingProtectIdx_ = static_cast<int>(idx);
        set(kLblProtectEditorTitle, sysclean::i18n::Text(L"编辑保护项 #") + std::to_wstring(idx + 1));
        int kindSel = 0;
        if (e.kind == ProtectKind::Directory) kindSel = 1;
        else if (e.kind == ProtectKind::Extension) kindSel = 2;
        SendMessageW(ctl(kCmbKind), CB_SETCURSEL, kindSel, 0);
        set(kEdtPath, e.path);
        set(kEdtDistro, e.distro);
        SendMessageW(ctl(kChkProtectEnabled), BM_SETCHECK, e.enabled ? BST_CHECKED : BST_UNCHECKED, 0);
        set(kLblProtectMsg, L"");
        UpdateProtectKindControls();
    }

    void SaveProtectionFromEditor() {
        ProtectionEntry raw;
        int kindSel = static_cast<int>(SendMessageW(ctl(kCmbKind), CB_GETCURSEL, 0, 0));
        if (kindSel == 1) raw.kind = ProtectKind::Directory;
        else if (kindSel == 2) raw.kind = ProtectKind::Extension;
        else raw.kind = ProtectKind::File;
        raw.path = text(kEdtPath);
        raw.distro = text(kEdtDistro);
        raw.enabled = (SendMessageW(ctl(kChkProtectEnabled), BM_GETCHECK, 0, 0) == BST_CHECKED);

        ProtectionEntry normalized;
        std::wstring err;
        if (!ValidateAndNormalizeProtection(raw, normalized, err)) {
            set(kLblProtectMsg, sysclean::i18n::Text(L"校验失败：") + err);
            set(kLblStatus, err);
            return;
        }
        if (HasDuplicateProtection(policy_.entries, normalized, editingProtectIdx_)) {
            err = sysclean::i18n::Text(L"已存在相同的保护项（类型、路径/扩展名与 WSL 发行版重复）。");
            set(kLblProtectMsg, sysclean::i18n::Text(L"校验失败：") + err);
            set(kLblStatus, err);
            return;
        }

        if (smoke_) {
            set(kLblProtectMsg, sysclean::i18n::Text(L"校验通过（烟雾模式未写入磁盘）。"));
            return;
        }

        bool isEdit = (editingProtectIdx_ >= 0 && editingProtectIdx_ < static_cast<int>(policy_.entries.size()));
        ProtectionEntry backup{};
        if (isEdit) {
            backup = policy_.entries[static_cast<size_t>(editingProtectIdx_)];
            policy_.entries[static_cast<size_t>(editingProtectIdx_)] = normalized;
        } else {
            policy_.entries.push_back(normalized);
        }

        if (!SavePolicyWithMessage(err)) {
            if (isEdit) policy_.entries[static_cast<size_t>(editingProtectIdx_)] = backup;
            else policy_.entries.pop_back();
            set(kLblProtectMsg, sysclean::i18n::Text(L"保存失败：") + err);
            set(kLblStatus, sysclean::i18n::Text(L"保存保护项失败：") + err);
            info(sysclean::i18n::Text(L"保存保护项失败：\n") + err);
            return;
        }

        RefreshProtectList();
        protectDirty_=false;
        protectEditorVisible_=false;
        UpdateProtectKindControls();
        set(kLblProtectMsg, isEdit ? sysclean::i18n::Text(L"已更新并保存保护项。") : sysclean::i18n::Text(L"已添加并保存新保护项。"));
        set(kLblStatus, isEdit ? sysclean::i18n::Text(L"保护项已保存。") : sysclean::i18n::Text(L"已新增保护项。"));
        if (!isEdit) ResetProtectEditor();
    }

    int SelectedProtectPolicyIndex() const {
        int rowIdx = selected(kListProtect);
        if (rowIdx < 0 || rowIdx >= static_cast<int>(filteredProtectIdx_.size())) return -1;
        return static_cast<int>(filteredProtectIdx_[static_cast<size_t>(rowIdx)]);
    }

    void ToggleSelectedProtection() {
        int idx = SelectedProtectPolicyIndex();
        if (idx < 0) {
            set(kLblProtectMsg, sysclean::i18n::Text(L"请先在列表中选择一项保护记录。"));
            return;
        }
        if (smoke_) {
            set(kLblProtectMsg, sysclean::i18n::Text(L"烟雾检查模式：已跳过切换保存。"));
            return;
        }
        auto& entry = policy_.entries[static_cast<size_t>(idx)];
        entry.enabled = !entry.enabled;
        std::wstring err;
        if (!SavePolicyWithMessage(err)) {
            entry.enabled = !entry.enabled;
            set(kLblProtectMsg, sysclean::i18n::Text(L"保存失败：") + err);
            info(sysclean::i18n::Text(L"切换保护项状态失败：\n") + err);
            return;
        }
        RefreshProtectList();
        if (editingProtectIdx_ == idx) LoadProtectEditor(static_cast<size_t>(idx));
        set(kLblProtectMsg, entry.enabled ? sysclean::i18n::Text(L"已启用选中保护项。") : sysclean::i18n::Text(L"已停用选中保护项。"));
    }

    void DeleteSelectedProtection() {
        int idx = SelectedProtectPolicyIndex();
        if (idx < 0) {
            set(kLblProtectMsg, sysclean::i18n::Text(L"请先在列表中选择要删除的保护项。"));
            return;
        }
        if (smoke_) {
            set(kLblProtectMsg, sysclean::i18n::Text(L"烟雾检查模式：已跳过删除。"));
            return;
        }
        const auto target = policy_.entries[static_cast<size_t>(idx)];
        if (!confirm(sysclean::i18n::Text(L"确认删除以下保护项吗？\n\n类型：") + ProtectKindLabel(target.kind) +
                     sysclean::i18n::Text(L"\n内容：") + target.path +
                     (target.distro.empty() ? L"" : (sysclean::i18n::Text(L"\nWSL 发行版：") + target.distro)) +
                     sysclean::i18n::Text(L"\n\n删除后，自动和手动清理将不再保护此对象；此操作不会删除其指向的文件或目录。"))) {
            return;
        }
        policy_.entries.erase(policy_.entries.begin() + idx);
        std::wstring err;
        if (!SavePolicyWithMessage(err)) {
            policy_.entries.insert(policy_.entries.begin() + idx, target);
            set(kLblProtectMsg, sysclean::i18n::Text(L"删除失败：") + err);
            info(sysclean::i18n::Text(L"删除保护项失败：\n") + err);
            return;
        }
        RefreshProtectList();
        protectEditorVisible_ = false;
        ResetProtectEditor();
        set(kLblProtectMsg, sysclean::i18n::Text(L"已删除保护项。"));
    }

    // -----------------------------------------------------------------------
    // Custom Rules View
    // -----------------------------------------------------------------------

    void RefreshRuleList() {
        if (!rulesViewCreated_) return;
        ScopedFlag guard(updatingUi_);
        HWND lv = ctl(kListRules);
        SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
        clear(kListRules);
        for (const auto& r : policy_.rules) {
            row(kListRules, {
                r.enabled ? sysclean::i18n::Text(L"已启用") : sysclean::i18n::Text(L"已停用"),
                r.name,
                r.root,
                r.include.empty() ? L"*" : r.include,
                r.exclude,
                FormatRuleConditions(r)
            });
        }
        SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
        fitListColumns(lv, 2);
        InvalidateRect(lv, nullptr, FALSE);
        set(kLblRuleCount, sysclean::i18n::Text(L"共 ") + FormatCount(policy_.rules.size()) + sysclean::i18n::Text(L" 条规则（不会自动运行）") + sysclean::i18n::Text(L" · 双击或按 Enter 编辑"));
    }

    bool ReadRuleFromEditor(CustomRule& out, std::wstring& err) const {
        out.name = Trim(text(kEdtRuleName));
        out.root = Trim(StripQuotes(Trim(text(kEdtRuleRoot))));
        out.include = Trim(text(kEdtRuleInc));
        out.exclude = Trim(text(kEdtRuleExc));
        out.recursive = (SendMessageW(ctl(kChkRuleRecursive), BM_GETCHECK, 0, 0) == BST_CHECKED);
        out.enabled = (SendMessageW(ctl(kChkRuleEnabled), BM_GETCHECK, 0, 0) == BST_CHECKED);

        if (!ParseRuleDays(text(kEdtRuleDays), out.days, err)) return false;
        if (!ParseRuleSize(text(kEdtRuleMin), out.minBytes, err)) return false;
        if (!ValidateRuleFields(out, err)) return false;
        return true;
    }

    std::wstring TryComputeEditorFingerprint() const {
        CustomRule r;
        std::wstring err;
        if (!ReadRuleFromEditor(r, err)) return L"";
        return RuleMatchFingerprint(r);
    }

    bool IsCurrentEditorPreviewValid() const {
        if (!hasPreview_ || previewFingerprint_.empty()) return false;
        std::wstring curFp = TryComputeEditorFingerprint();
        return !curFp.empty() && curFp == previewFingerprint_;
    }

    void UpdateRuleSaveButton() {
        bool ready = !busy() && IsCurrentEditorPreviewValid();
        EnableWindow(ctl(kBtnRuleSave), ready);
        set(kBtnRuleSave, ready ? sysclean::i18n::Text(L"保存规则") : sysclean::i18n::Text(L"保存规则（需预览）"));
        UpdateRuleStepsAndConditions();
    }

    void InvalidatePreview(const std::wstring& hint) {
        hasPreview_ = false;
        previewFingerprint_.clear();
        previewCreatedUnix_ = 0;
        previewRows_.clear();
        {
            ScopedFlag guard(updatingUi_);
            clear(kListPreview);
        }
        set(kLblPreviewSummary, hint.empty() ? FormatPreviewSummaryText({}, false) : hint);
        UpdateRuleSaveButton();
        UpdatePreviewSummaryAndButtons();
    }

    void OnRuleMatchFieldChanged() {
        if (hasPreview_ && !IsCurrentEditorPreviewValid()) {
            InvalidatePreview(sysclean::i18n::Text(L"匹配条件已变更，请重新点击「预览匹配文件」后再保存或执行。"));
        } else {
            UpdateRuleSaveButton();
        }
    }

    void ResetRuleEditor() {
        ruleDirty_=false;
        ScopedFlag guard(updatingUi_);
        editingRuleIdx_ = -1;
        ruleIsNewOrDup_ = true;
        set(kEdtRuleName, L"");
        set(kEdtRuleRoot, L"");
        set(kEdtRuleInc, L"*");
        set(kEdtRuleExc, L"");
        set(kEdtRuleDays, L"30");
        set(kEdtRuleMin, L"0");
        SendMessageW(ctl(kChkRuleRecursive), BM_SETCHECK, BST_CHECKED, 0);
        SendMessageW(ctl(kChkRuleEnabled), BM_SETCHECK, BST_CHECKED, 0);
        InvalidatePreview(sysclean::i18n::Text(L"新建规则：填写后请先点击「预览匹配文件」，确认无误后再保存。"));
    }

    void LoadRuleEditor(size_t idx) {
        if (idx >= policy_.rules.size()) return;
        ruleEditorVisible_=true; ruleStage_=0; UpdateRuleVisibility();
        ruleDirty_=false;
        ScopedFlag guard(updatingUi_);
        const auto& r = policy_.rules[idx];
        editingRuleIdx_ = static_cast<int>(idx);
        ruleIsNewOrDup_ = false;
        set(kEdtRuleName, r.name);
        set(kEdtRuleRoot, r.root);
        set(kEdtRuleInc, r.include);
        set(kEdtRuleExc, r.exclude);
        set(kEdtRuleDays, std::to_wstring(r.days));
        set(kEdtRuleMin, std::to_wstring(r.minBytes));
        SendMessageW(ctl(kChkRuleRecursive), BM_SETCHECK, r.recursive ? BST_CHECKED : BST_UNCHECKED, 0);
        SendMessageW(ctl(kChkRuleEnabled), BM_SETCHECK, r.enabled ? BST_CHECKED : BST_UNCHECKED, 0);
        InvalidatePreview(sysclean::i18n::Text(L"已载入规则「") + r.name + sysclean::i18n::Text(L"」：修改或保存前请先点击「预览匹配文件」。"));
    }

    void DuplicateSelectedRule() {
        int idx = selected(kListRules);
        if (idx < 0 || idx >= static_cast<int>(policy_.rules.size())) {
            set(kLblStatus, sysclean::i18n::Text(L"请先选择要复制的规则。"));
            return;
        }
        ruleEditorVisible_=true; ruleStage_=0; ruleDirty_=true; UpdateRuleVisibility();
        ScopedFlag guard(updatingUi_);
        const auto& r = policy_.rules[static_cast<size_t>(idx)];
        editingRuleIdx_ = -1;
        ruleIsNewOrDup_ = true;
        set(kEdtRuleName, r.name + sysclean::i18n::Text(L" (副本)"));
        set(kEdtRuleRoot, r.root);
        set(kEdtRuleInc, r.include);
        set(kEdtRuleExc, r.exclude);
        set(kEdtRuleDays, std::to_wstring(r.days));
        set(kEdtRuleMin, std::to_wstring(r.minBytes));
        SendMessageW(ctl(kChkRuleRecursive), BM_SETCHECK, r.recursive ? BST_CHECKED : BST_UNCHECKED, 0);
        SendMessageW(ctl(kChkRuleEnabled), BM_SETCHECK, BST_CHECKED, 0);
        InvalidatePreview(sysclean::i18n::Text(L"已复制规则到编辑区：保存前必须先点击「预览匹配文件」。"));
    }

    void ToggleSelectedRule() {
        int idx = selected(kListRules);
        if (idx < 0 || idx >= static_cast<int>(policy_.rules.size())) {
            set(kLblStatus, sysclean::i18n::Text(L"请先选择要启用/停用的规则。"));
            return;
        }
        if (smoke_) {
            set(kLblStatus, sysclean::i18n::Text(L"烟雾检查模式：已跳过切换保存。"));
            return;
        }
        auto& r = policy_.rules[static_cast<size_t>(idx)];
        r.enabled = !r.enabled;
        std::wstring err;
        if (!SavePolicyWithMessage(err)) {
            r.enabled = !r.enabled;
            set(kLblStatus, sysclean::i18n::Text(L"保存失败：") + err);
            info(sysclean::i18n::Text(L"切换规则状态失败：\n") + err);
            return;
        }
        RefreshRuleList();
        if (editingRuleIdx_ == idx) {
            ScopedFlag guard(updatingUi_);
            SendMessageW(ctl(kChkRuleEnabled), BM_SETCHECK, r.enabled ? BST_CHECKED : BST_UNCHECKED, 0);
        }
        set(kLblStatus, r.enabled ? sysclean::i18n::Text(L"已启用规则（不会自动执行）。") : sysclean::i18n::Text(L"已停用规则。"));
    }

    void DeleteSelectedRule() {
        int idx = selected(kListRules);
        if (idx < 0 || idx >= static_cast<int>(policy_.rules.size())) {
            set(kLblStatus, sysclean::i18n::Text(L"请先选择要删除的规则。"));
            return;
        }
        if (smoke_) {
            set(kLblStatus, sysclean::i18n::Text(L"烟雾检查模式：已跳过删除。"));
            return;
        }
        const CustomRule backup = policy_.rules[static_cast<size_t>(idx)];
        if (!confirm(sysclean::i18n::Text(L"确认删除自定义规则「") + backup.name + sysclean::i18n::Text(L"」吗？"))) {
            return;
        }
        policy_.rules.erase(policy_.rules.begin() + idx);
        std::wstring err;
        if (!SavePolicyWithMessage(err)) {
            policy_.rules.insert(policy_.rules.begin() + idx, backup);
            set(kLblStatus, sysclean::i18n::Text(L"删除失败：") + err);
            info(sysclean::i18n::Text(L"删除规则失败：\n") + err);
            return;
        }
        RefreshRuleList();
        ResetRuleEditor();
        set(kLblStatus, sysclean::i18n::Text(L"已删除规则「") + backup.name + L"」。");
    }

    void SaveRuleFromEditor() {
        CustomRule rule;
        std::wstring err;
        if (!ReadRuleFromEditor(rule, err)) {
            set(kLblStatus, err);
            if (!smoke_) info(sysclean::i18n::Text(L"规则校验失败：\n") + err);
            return;
        }
        if (!IsCurrentEditorPreviewValid()) {
            set(kLblStatus, sysclean::i18n::Text(L"保存前必须针对当前匹配条件执行一次成功的预览。"));
            UpdateRuleSaveButton();
            return;
        }
        if (!policy_.ValidateRule(rule, err)) {
            set(kLblStatus, sysclean::i18n::Text(L"策略校验失败：") + err);
            if (!smoke_) info(sysclean::i18n::Text(L"策略校验失败：\n") + err);
            return;
        }
        if (smoke_) {
            set(kLblStatus, sysclean::i18n::Text(L"烟雾检查模式：已跳过保存规则。"));
            return;
        }

        bool isEdit = (!ruleIsNewOrDup_ && editingRuleIdx_ >= 0 &&
                       editingRuleIdx_ < static_cast<int>(policy_.rules.size()));
        CustomRule backup{};
        if (isEdit) {
            backup = policy_.rules[static_cast<size_t>(editingRuleIdx_)];
            policy_.rules[static_cast<size_t>(editingRuleIdx_)] = rule;
        } else {
            policy_.rules.push_back(rule);
            editingRuleIdx_ = static_cast<int>(policy_.rules.size()) - 1;
            ruleIsNewOrDup_ = false;
        }

        if (!SavePolicyWithMessage(err)) {
            if (isEdit) policy_.rules[static_cast<size_t>(editingRuleIdx_)] = backup;
            else {
                policy_.rules.pop_back();
                editingRuleIdx_ = -1;
                ruleIsNewOrDup_ = true;
            }
            set(kLblStatus, sysclean::i18n::Text(L"保存规则失败：") + err);
            info(sysclean::i18n::Text(L"保存规则失败：\n") + err);
            return;
        }

        RefreshRuleList();
        set(kLblStatus, sysclean::i18n::Text(L"规则「") + rule.name + sysclean::i18n::Text(L"」已保存（规则不会自动执行）。"));
        ruleDirty_=false;
        ruleEditorVisible_=false; UpdateRuleVisibility();
    }

