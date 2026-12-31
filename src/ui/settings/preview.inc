    // -----------------------------------------------------------------------
    // Async Preview
    // -----------------------------------------------------------------------

    void StartRulePreview() {
        if (busy()) return;
        if (smoke_) {
            set(kLblStatus, sysclean::i18n::Text(L"烟雾检查模式：已跳过预览扫描。"));
            return;
        }

        CustomRule rule;
        std::wstring err;
        if (!ReadRuleFromEditor(rule, err)) {
            set(kLblStatus, err);
            info(sysclean::i18n::Text(L"无法预览：\n") + err);
            return;
        }

        ProtectionPolicy policyCopy = policy_;
        std::wstring fp = RuleMatchFingerprint(rule);

        ruleStage_=1; UpdateRuleVisibility();

        InvalidatePreview(sysclean::i18n::Text(L"正在异步预览匹配文件，请稍候..."));
        set(kLblStatus, sysclean::i18n::Text(L"正在扫描预览规则「") + rule.name + L"」...");
        pendingPreviewRows_.clear();
        pendingPreviewErr_.clear();
        pendingPreviewFp_ = fp;
        pendingPreviewRule_ = rule;
        pendingPreviewCancelled_ = false;
        pendingPreviewRuleValid_ = false;
        UpdateBusyState(true);

        async(
            [this, policyCopy, rule]() {
                std::wstring errLocal;
                if (!policyCopy.ValidateRule(rule, errLocal)) {
                    pendingPreviewErr_ = errLocal.empty() ? sysclean::i18n::Text(L"规则校验未通过。") : errLocal;
                    pendingPreviewRuleValid_ = false;
                    return;
                }
                pendingPreviewRuleValid_ = true;

                std::vector<CleanItem> items = policyCopy.Preview(rule, cancel, errLocal);
                pendingPreviewErr_ = errLocal;
                if (cancel.load(std::memory_order_relaxed)) {
                    pendingPreviewCancelled_ = true;
                    return;
                }

                std::vector<PreviewRow> rows;
                rows.reserve(items.size());
                int64_t minAgeSec = static_cast<int64_t>(rule.days) * 86400LL;

                for (const auto& item : items) {
                    if (cancel.load(std::memory_order_relaxed)) {
                        pendingPreviewCancelled_ = true;
                        break;
                    }
                    PreviewRow pr;
                    pr.path = item.path;
                    pr.sizeBytes = item.sizeBytes;
                    pr.lastModifiedUnix = item.lastModifiedUnix;
                    pr.checked = false; // MUST default to unchecked

                    if (item.actionKind != ItemActionKind::RemoveFile) {
                        pr.eligible = false;
                        pr.skipReason = sysclean::i18n::Text(L"安全跳过：仅支持单个文件");
                        rows.push_back(std::move(pr));
                        continue;
                    }
                    if (policyCopy.Blocks(item.path, false)) {
                        pr.eligible = false;
                        pr.skipReason = sysclean::i18n::Text(L"安全跳过：命中白名单保护");
                        rows.push_back(std::move(pr));
                        continue;
                    }

                    std::wstring shellPath;
                    RecycleItemStatus rcStatus = RecycleItemStatus::Failed;
                    if (!IsPathSupportedForRecycleBin(item.path, shellPath, rcStatus, true)) {
                        pr.eligible = false;
                        pr.skipReason = sysclean::i18n::Text(L"安全跳过：路径不支持回收站或不存在");
                        rows.push_back(std::move(pr));
                        continue;
                    }

                    FileIdentity id{};
                    int64_t ageSec = 0;
                    std::wstring idReason;
                    if (!CaptureFileIdentity(item.path, id, ageSec, idReason)) {
                        pr.eligible = false;
                        pr.skipReason = sysclean::i18n::Text(L"安全跳过：") + idReason;
                        rows.push_back(std::move(pr));
                        continue;
                    }

                    if (id.sizeBytes < rule.minBytes) {
                        pr.eligible = false;
                        pr.sizeBytes = id.sizeBytes;
                        pr.lastModifiedUnix = id.lastWriteUnix;
                        pr.skipReason = sysclean::i18n::Text(L"安全跳过：小于规则最小大小");
                        rows.push_back(std::move(pr));
                        continue;
                    }
                    if (ageSec < minAgeSec) {
                        pr.eligible = false;
                        pr.sizeBytes = id.sizeBytes;
                        pr.lastModifiedUnix = id.lastWriteUnix;
                        pr.skipReason = sysclean::i18n::Text(L"安全跳过：未达到规则最小天数");
                        rows.push_back(std::move(pr));
                        continue;
                    }

                    pr.eligible = true;
                    pr.identity = id;
                    pr.sizeBytes = id.sizeBytes;
                    pr.lastModifiedUnix = id.lastWriteUnix;
                    pr.skipReason = sysclean::i18n::Text(L"可勾选（默认未选）");
                    rows.push_back(std::move(pr));
                }

                pendingPreviewRows_ = std::move(rows);
            },
            [this]() {
                if (!IsWindow(hwnd)) return;
                if (pendingPreviewCancelled_) {
                    InvalidatePreview(sysclean::i18n::Text(L"预览已取消。"));
                    set(kLblStatus, sysclean::i18n::Text(L"预览操作已取消。"));
                    UpdateBusyState(false);
                    return;
                }
                if (!pendingPreviewRuleValid_ || !pendingPreviewErr_.empty()) {
                    InvalidatePreview(sysclean::i18n::Text(L"预览失败：") + pendingPreviewErr_);
                    set(kLblStatus, sysclean::i18n::Text(L"预览校验失败：") + pendingPreviewErr_);
                    UpdateBusyState(false);
                    return;
                }

                previewRows_ = std::move(pendingPreviewRows_);
                previewFingerprint_ = pendingPreviewFp_;
                previewRuleSnapshot_ = pendingPreviewRule_;
                previewCreatedUnix_ = NowUnixSeconds();
                hasPreview_ = true;

                PopulatePreviewList();
                UpdateBusyState(false);

                std::wstring status = sysclean::i18n::Text(L"预览完成，所有项目默认未勾选。");
                if (!pendingPreviewErr_.empty()) {
                    status += sysclean::i18n::Text(L" 提示：") + pendingPreviewErr_;
                }
                set(kLblStatus, status);
            });
    }

    void PopulatePreviewList() {
        if (!rulesViewCreated_) return;
        ScopedFlag guard(updatingUi_);
        HWND lv = ctl(kListPreview);
        SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
        clear(kListPreview);
        for (size_t i = 0; i < previewRows_.size(); ++i) {
            const auto& pr = previewRows_[i];
            int rIdx = row(kListPreview, {
                pr.path,
                pr.eligible ? sysclean::i18n::Text(L"可清理") : sysclean::i18n::Text(L"已跳过"),
                FormatBytes(pr.sizeBytes),
                FormatUnixLocal(pr.lastModifiedUnix),
                pr.skipReason
            });
            ListView_SetCheckState(lv, rIdx, FALSE);
        }
        SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
        fitListColumns(lv, 0);
        InvalidateRect(lv, nullptr, FALSE);
        UpdatePreviewSummaryAndButtons();
    }

    void ClearPreviewChecks() {
        ScopedFlag guard(updatingUi_);
        HWND lv = ctl(kListPreview);
        for (size_t i = 0; i < previewRows_.size(); ++i) {
            previewRows_[i].checked = false;
            ListView_SetCheckState(lv, static_cast<int>(i), FALSE);
        }
        UpdatePreviewSummaryAndButtons();
    }

    void UpdatePreviewSummaryAndButtons() {
        PreviewSummary s = ComputePreviewSummary(previewRows_);
        set(kLblPreviewSummary, FormatPreviewSummaryText(s, hasPreview_));
        set(kBtnPrevExec, sysclean::i18n::Text(L"移入回收站（已选 ") + FormatCount(s.checkedCount) + L"）");
        bool canExec = !busy() && hasPreview_ && IsCurrentEditorPreviewValid() && s.checkedCount > 0;
        EnableWindow(ctl(kBtnPrevExec), canExec);
        ShowWindow(ctl(kBtnPrevExec), activeView_==1 && ruleEditorVisible_ && ruleStage_==1 && s.checkedCount>0?SW_SHOW:SW_HIDE);
        EnableWindow(ctl(kBtnPrevClear), !busy() && hasPreview_ && s.checkedCount > 0);
    }

    // -----------------------------------------------------------------------
    // Fresh Revalidation + Recycle Bin Execution
    // -----------------------------------------------------------------------

    void ExecuteCheckedPreviewItems() {
        if (busy()) return;
        if (smoke_) {
            set(kLblStatus, sysclean::i18n::Text(L"烟雾检查模式：已跳过执行。"));
            return;
        }
        if (!hasPreview_ || !IsCurrentEditorPreviewValid()) {
            set(kLblStatus, sysclean::i18n::Text(L"预览已失效或规则条件已修改，请重新预览。"));
            UpdatePreviewSummaryAndButtons();
            return;
        }
        if (!IsPreviewFresh(NowUnixSeconds(), previewCreatedUnix_, kMaxPreviewAgeSeconds)) {
            InvalidatePreview(sysclean::i18n::Text(L"预览结果已过期（超过 10 分钟），请重新预览后再执行。"));
            set(kLblStatus, sysclean::i18n::Text(L"预览已过期，请重新预览。"));
            return;
        }

        std::vector<size_t> checkedIdx = CollectExecutableRowIndices(previewRows_);
        if (checkedIdx.empty()) {
            set(kLblStatus, sysclean::i18n::Text(L"未勾选任何可清理文件。"));
            return;
        }

        uint64_t checkedBytes = 0;
        std::vector<PreviewRow> selectedSnapshot;
        selectedSnapshot.reserve(checkedIdx.size());
        for (size_t i : checkedIdx) {
            checkedBytes += previewRows_[i].sizeBytes;
            selectedSnapshot.push_back(previewRows_[i]);
        }

        std::wstring confirmMsg =
            sysclean::i18n::Text(L"即将把规则「") + previewRuleSnapshot_.name + sysclean::i18n::Text(L"」中明确勾选的 ") +
            FormatCount(selectedSnapshot.size()) + sysclean::i18n::Text(L" 个文件（共 ") + FormatBytes(checkedBytes) +
            sysclean::i18n::Text(L"）移入回收站。\n\n"
            L"• 执行前将重新校验每个文件的身份、大小、修改时间与白名单保护。\n"
            L"• 仅使用回收站模式（useRecycleBin = true），不会永久删除。\n"
            L"• 自定义规则不会自动运行。\n\n"
            L"确认继续吗？");
        if (!confirm(confirmMsg)) {
            return;
        }

        ProtectionPolicy policyCopy = policy_;
        CustomRule ruleCopy = previewRuleSnapshot_;
        pendingCleanReport_ = {};
        pendingRevalSkipped_ = 0;
        pendingRevalNotes_.clear();
        pendingCleanRan_ = false;
        pendingCleanCancelled_ = false;
        pendingCleanErr_.clear();

        set(kLblStatus, sysclean::i18n::Text(L"正在重新校验文件身份并移入回收站..."));
        UpdateBusyState(true);

        async(
            [this, policyCopy, ruleCopy, selectedSnapshot]() {
                std::wstring errLocal;
                if (!policyCopy.ValidateRule(ruleCopy, errLocal)) {
                    pendingCleanErr_ = sysclean::i18n::Text(L"规则校验失败，已中止执行：") + errLocal;
                    return;
                }

                ScanReport report;
                RuleResult rr;
                rr.id = "custom_rule_exec";
                rr.category = CategoryId::SysTemp;
                rr.name = ruleCopy.name;
                rr.description = sysclean::i18n::Text(L"自定义规则手动勾选执行");
                rr.risk = RiskLevel::Moderate;

                size_t skipped = 0;
                std::vector<std::wstring> notes;

                for (const auto& snap : selectedSnapshot) {
                    if (cancel.load(std::memory_order_relaxed)) {
                        pendingCleanCancelled_ = true;
                        break;
                    }
                    if (policyCopy.Blocks(snap.path, false)) {
                        ++skipped;
                        if (notes.size() < 5) notes.push_back(sysclean::i18n::Text(L"白名单跳过: ") + GetFileName(snap.path));
                        continue;
                    }

                    std::wstring shellPath;
                    RecycleItemStatus rcStatus = RecycleItemStatus::Failed;
                    if (!IsPathSupportedForRecycleBin(snap.path, shellPath, rcStatus, true)) {
                        ++skipped;
                        if (notes.size() < 5) notes.push_back(sysclean::i18n::Text(L"不支持回收站或缺失: ") + GetFileName(snap.path));
                        continue;
                    }

                    FileIdentity freshId{};
                    int64_t ageSec = 0;
                    std::wstring reason;
                    if (!CaptureFileIdentity(snap.path, freshId, ageSec, reason)) {
                        ++skipped;
                        if (notes.size() < 5) notes.push_back(reason + L": " + GetFileName(snap.path));
                        continue;
                    }
                    if (!VerifyIdentityMatchesAndConstraints(snap.identity, freshId, ruleCopy, ageSec, reason)) {
                        ++skipped;
                        if (notes.size() < 5) notes.push_back(reason + L": " + GetFileName(snap.path));
                        continue;
                    }

                    CleanItem ci;
                    ci.path = snap.path;
                    ci.detail = sysclean::i18n::Text(L"自定义规则：") + ruleCopy.name;
                    ci.volumeSerial = freshId.volumeSerial;
                    ci.fileIndex = CombineFileSize(freshId.fileIndexHigh,freshId.fileIndexLow);
                    ci.creationTimeRaw = freshId.creationTimeRaw;
                    ci.writeTimeRaw = CombineFileSize(freshId.lastWriteHigh,freshId.lastWriteLow);
                    ci.hasIdentity = freshId.valid;
                    ci.sizeBytes = freshId.sizeBytes;
                    ci.lastModifiedUnix = freshId.lastWriteUnix;
                    ci.actionKind = ItemActionKind::RemoveFile;
                    ci.selected = true;
                    ci.cleaned = false;
                    rr.items.push_back(std::move(ci));
                }

                pendingRevalSkipped_ = skipped;
                pendingRevalNotes_ = std::move(notes);

                if (pendingCleanCancelled_ || rr.items.empty()) {
                    return;
                }

                report.rules.push_back(std::move(rr));
                CleanOptions opts;
                opts.useRecycleBin = true;
                opts.dryRun = false;
                opts.backupRegistry = false;

                Engine engine;
                pendingCleanReport_ = engine.Clean(report, opts, cancel);
                pendingRevalSkipped_ += pendingCleanReport_.itemsSkippedChanged + pendingCleanReport_.itemsSkippedProtectedAtClean;
                pendingCleanRan_ = true;
            },
            [this]() {
                if (!IsWindow(hwnd)) return;

                if (!pendingCleanErr_.empty()) {
                    set(kLblStatus, pendingCleanErr_);
                    UpdateBusyState(false);
                    info(pendingCleanErr_);
                    return;
                }

                // Invalidate executed preview so user cannot blindly re-run stale items
                InvalidatePreview(sysclean::i18n::Text(L"执行已完成。如需继续清理，请重新点击「预览匹配文件」。"));
                UpdateBusyState(false);

                std::wstring summary;
                if (pendingCleanCancelled_) {
                    summary = sysclean::i18n::Text(L"操作已取消。");
                } else if (!pendingCleanRan_) {
                    summary = sysclean::i18n::Text(L"没有任何文件通过执行前重新校验。\n校验跳过：") +
                              FormatCount(pendingRevalSkipped_) + sysclean::i18n::Text(L" 项。");
                } else {
                    const auto& r = pendingCleanReport_;
                    summary = sysclean::i18n::Text(L"已移入回收站：") + FormatCount(r.itemsRecycled) + sysclean::i18n::Text(L" 项（") +
                              FormatBytes(r.bytesRecycled) + sysclean::i18n::Text(L"）\n"
                              L"校验跳过（变更/保护/条件不符）：") + FormatCount(pendingRevalSkipped_) + sysclean::i18n::Text(L" 项\n"
                              L"占用/权限跳过：") + FormatCount(r.itemsSkippedLocked) + sysclean::i18n::Text(L" 项\n"
                              L"回收站不支持跳过：") + FormatCount(r.itemsSkippedUnsupported) + sysclean::i18n::Text(L" 项\n"
                              L"错误数：") + FormatCount(r.errorsCount) + sysclean::i18n::Text(L" 项");
                    if (r.cancelled) summary += sysclean::i18n::Text(L"\n状态：部分执行后已取消。");
                    for (const auto& n : r.notes) {
                        summary += L"\n• " + n;
                    }
                }
                for (const auto& n : pendingRevalNotes_) {
                    summary += L"\n• " + n;
                }

                set(kLblStatus, sysclean::i18n::Text(L"移入回收站 ") + FormatCount(pendingCleanReport_.itemsRecycled) +
                                sysclean::i18n::Text(L" 项（") + FormatBytes(pendingCleanReport_.bytesRecycled) +
                                sysclean::i18n::Text(L"），校验跳过 ") + FormatCount(pendingRevalSkipped_) +
                                sysclean::i18n::Text(L" 项，锁定 ") + FormatCount(pendingCleanReport_.itemsSkippedLocked) +
                                sysclean::i18n::Text(L" 项，错误 ") + FormatCount(pendingCleanReport_.errorsCount) + sysclean::i18n::Text(L" 项。"));
                info(summary);
            });
    }
