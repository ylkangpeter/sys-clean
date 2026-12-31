public:
    SIZE designSize() const override {return {896,528};}
    explicit MigrationPageWindow(bool smokeMode) : smoke_(smokeMode) {}

    void init() override {
        const int shift = isEmbedded() ? 24 : 0;
        const int halfShift = shift / 2;
        label(kLblTitle, sysclean::i18n::Text(L"数据迁移向导（复制 + 校验 + 保留源目录）"), 16, 8, 864, 24, !isEmbedded());
        label(kLblBanner, sysclean::i18n::Text(L"支持下载目录 / npm / pip 安全迁移至非系统 NTFS 分区；Docker/WSL/AI 仅估算与指引。"), 16, 32 - shift, 864, 18);
        ApplyStaticEllipsis(ctl(kLblBanner), SS_ENDELLIPSIS);

        button(kBtnStep1, sysclean::i18n::Text(L"① 候选项与说明"), 16, 56 - shift, 186, 30);
        button(kBtnStep2, sysclean::i18n::Text(L"② 目标目录与预检"), 210, 56 - shift, 200, 30);
        button(kBtnStep3, sysclean::i18n::Text(L"③ 复制与校验"), 418, 56 - shift, 142, 30);
        button(kBtnStep4, sysclean::i18n::Text(L"④ 恢复与回滚"), 568, 56 - shift, 170, 30);

        // Step 1
        label(kLblCandTitle, sysclean::i18n::Text(L"可迁移候选项（自动检测大小与状态）"), 16, 98 - shift, 760, 20);
        ApplyStaticEllipsis(ctl(kLblCandTitle), SS_ENDELLIPSIS);
        button(kBtnRefresh, sysclean::i18n::Text(L"刷新检测"), 792, 94 - shift, 88, 28);
        candWidths_ = {132, 260, 96, 78, 112, 186};
        list(kListCand, 16, 126 - shift, 864, 166 + halfShift, {
            {sysclean::i18n::Text(L"名称"), candWidths_[0]},
            {sysclean::i18n::Text(L"当前路径"), candWidths_[1]},
            {sysclean::i18n::Text(L"大小"), candWidths_[2]},
            {sysclean::i18n::Text(L"文件数"), candWidths_[3]},
            {sysclean::i18n::Text(L"状态"), candWidths_[4]},
            {sysclean::i18n::Text(L"配置来源 / 提示"), candWidths_[5]}
        }, false, true, 1);
        RightAlignCols(ctl(kListCand), {2, 3});

        label(kLblGuidTitle, sysclean::i18n::Text(L"大型开发数据只读评估与手动迁移指引（不自动迁移）"), 16, 300 - halfShift, 864, 20);
        ApplyStaticEllipsis(ctl(kLblGuidTitle), SS_ENDELLIPSIS);
        guidWidths_ = {124, 240, 100, 400};
        list(kListGuid, 16, 324 - halfShift, 864, 146 + halfShift, {
            {sysclean::i18n::Text(L"组件"), guidWidths_[0]},
            {sysclean::i18n::Text(L"检测路径"), guidWidths_[1]},
            {sysclean::i18n::Text(L"估算大小"), guidWidths_[2]},
            {sysclean::i18n::Text(L"手动迁移指引"), guidWidths_[3]}
        }, false, true, 3);
        RightAlignCols(ctl(kListGuid), {2});

        // Step 2
        label(kLblTargetInfo, sysclean::i18n::Text(L"请先在步骤 ① 选择一个可迁移的候选项。"), 16, 96 - shift, 864, 22);
        ApplyStaticEllipsis(ctl(kLblTargetInfo), SS_PATHELLIPSIS);
        volWidths_ = {72, 120, 80, 104, 104, 184, 200};
        list(kListVol, 16, 122 - shift, 864, 130, {
            {sysclean::i18n::Text(L"盘符"), volWidths_[0]},
            {sysclean::i18n::Text(L"卷标"), volWidths_[1]},
            {sysclean::i18n::Text(L"文件系统"), volWidths_[2]},
            {sysclean::i18n::Text(L"可用空间"), volWidths_[3]},
            {sysclean::i18n::Text(L"总空间"), volWidths_[4]},
            {sysclean::i18n::Text(L"可用性"), volWidths_[5]},
            {sysclean::i18n::Text(L"卷 GUID"), volWidths_[6]}
        }, false, true, 6);
        RightAlignCols(ctl(kListVol), {3, 4});
        label(kLblDst, sysclean::i18n::Text(L"目标目录:"), 16, 264 - shift, 132, 20);
        edit(kEditDst, L"", 152, 260 - shift, 508, 26);
        button(kBtnBrowseDst, sysclean::i18n::Text(L"浏览..."), 668, 259 - shift, 88, 28);
        button(kBtnPreflight, sysclean::i18n::Text(L"运行预检"), 764, 259 - shift, 116, 28);
        add(kEditPlan, L"EDIT", L"", 16, 294 - shift, 864, 176 + shift, WS_TABSTOP | WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL);

        // Step 3
        label(kLblExecHint, sysclean::i18n::Text(L"安全承诺：先复制并校验 SHA-256，切换配置后源目录完整保留；清理原文件请前往步骤 ④ 单独确认。"), 16, 96 - shift, 864, 24);
        ApplyStaticEllipsis(ctl(kLblExecHint), SS_ENDELLIPSIS);
        button(kBtnStartMig, sysclean::i18n::Text(L"开始迁移（复制 + 校验）"), 16, 126 - shift, 246, 34);
        add(kProgress, PROGRESS_CLASSW, L"", 16, 170 - shift, 864, 20, PBS_SMOOTH);
        SendMessageW(ctl(kProgress), PBM_SETRANGE32, 0, 1000);
        label(kLblProgText, sysclean::i18n::Text(L"等待开始..."), 16, 198 - shift, 864, 22);
        ApplyStaticEllipsis(ctl(kLblProgText), SS_PATHELLIPSIS);
        add(kEditExecLog, L"EDIT", L"", 16, 226 - shift, 864, 244 + shift, WS_TABSTOP | WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL);

        // Step 4
        label(kLblPendTitle, sysclean::i18n::Text(L"中断或待处理任务（打开时自动检测；回滚与清理源目录为独立确认操作）"), 16, 98 - shift, 760, 20);
        ApplyStaticEllipsis(ctl(kLblPendTitle), SS_ENDELLIPSIS);
        button(kBtnPendRefresh, sysclean::i18n::Text(L"刷新"), 792, 94 - shift, 88, 28);
        pendWidths_ = {132, 96, 96, 210, 210, 120};
        list(kListPend, 16, 126 - shift, 864, 166 + halfShift, {
            {sysclean::i18n::Text(L"任务 ID"), pendWidths_[0]},
            {sysclean::i18n::Text(L"类型"), pendWidths_[1]},
            {sysclean::i18n::Text(L"阶段"), pendWidths_[2]},
            {sysclean::i18n::Text(L"源路径"), pendWidths_[3]},
            {sysclean::i18n::Text(L"目标路径"), pendWidths_[4]},
            {sysclean::i18n::Text(L"大小 / 文件"), pendWidths_[5]}
        }, false, true, 3);
        button(kBtnResumeVerify, sysclean::i18n::Text(L"恢复校验"), 16, 300 - halfShift, 158, 30);
        button(kBtnRollback, sysclean::i18n::Text(L"回滚迁移"), 182, 300 - halfShift, 154, 30);
        button(kBtnCleanupSrc, sysclean::i18n::Text(L"清理源目录"), 344, 300 - halfShift, 156, 30);
        button(kBtnCopyPend, sysclean::i18n::Text(L"复制完整路径"), 508, 300 - halfShift, 120, 30);
        add(kEditPendDetail, L"EDIT", L"", 16, 338 - halfShift, 864, 132 + halfShift, WS_TABSTOP | WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL);

        // Footer
        button(kBtnPrev, sysclean::i18n::Text(L"上一步"), 16, 484, 88, 32);
        button(kBtnNext, sysclean::i18n::Text(L"下一步"), 112, 484, 88, 32);
        button(kBtnCancelMig, sysclean::i18n::Text(L"取消任务"), 208, 484, 112, 32);
        label(kLblFooter, sysclean::i18n::Text(L"就绪"), 332, 490, 548, 22);
        ApplyStaticEllipsis(ctl(kLblFooter), SS_PATHELLIPSIS);

        anchor({kLblTitle, kLblBanner, kLblCandTitle, kLblTargetInfo, kLblExecHint, kProgress, kLblProgText, kLblPendTitle}, 0, 0, 1, 0);
        anchor({kBtnRefresh, kBtnPendRefresh}, 1, 0, 0, 0);
        anchor({kListCand, kListPend}, 0, 0, 1, 0.5f);
        anchor({kListVol}, 0, 0, 1, 0.45f);
        anchor({kLblGuidTitle}, 0, 0.5f, 1, 0);
        anchor({kBtnResumeVerify, kBtnRollback, kBtnCleanupSrc, kBtnCopyPend}, 0, 0.5f, 0, 0);
        anchor({kLblDst}, 0, 0.45f, 0, 0);
        anchor({kEditDst}, 0, 0.45f, 1, 0);
        anchor({kBtnBrowseDst, kBtnPreflight}, 1, 0.45f, 0, 0);
        anchor({kListGuid, kEditPendDetail}, 0, 0.5f, 1, 0.5f);
        anchor({kEditPlan}, 0, 0.45f, 1, 0.55f);
        anchor({kEditExecLog}, 0, 0, 1, 1);
        anchor({kBtnPrev, kBtnNext, kBtnCancelMig}, 0, 1, 0, 0);
        anchor({kLblFooter}, 0, 1, 1, 0);
        highlight(kBtnNext);
        switchStep(0);
        if (smoke_) {
            set(kLblFooter, sysclean::i18n::Text(L"冒烟模式：未执行真实检测、迁移、回滚或日志写入。"));
            set(kEditPlan, sysclean::i18n::Text(L"冒烟测试已完成四步向导控件初始化。"));
            set(kEditExecLog, sysclean::i18n::Text(L"冒烟测试模式未触发任何后台任务。"));
            set(kEditPendDetail, sysclean::i18n::Text(L"冒烟测试模式未读取迁移日志。"));
            updateButtons();
        } else {
            startDiscovery(true);
        }
    }

    void command(int id, int code) override {
        if (id == kEditDst && code == EN_CHANGE) {
            planValid_ = false;
            if (ctl(kBtnStartMig)) {
                set(kEditPlan, sysclean::i18n::Text(L"目标已更改，请重新运行预检。"));
                updateButtons();
            }
            return;
        }
        if (id == kBtnCancelMig) {
            if (busy()) {
                cancel.store(true);
                set(kBtnCancelMig, sysclean::i18n::Text(L"正在取消..."));
                set(kLblFooter, sysclean::i18n::Text(L"正在请求取消当前迁移任务..."));
            }
            return;
        }
        if (id >= kBtnStep1 && id <= kBtnStep4) { switchStep(id - kBtnStep1); return; }
        if (id == kBtnPrev) { switchStep((std::max)(0, step_ - 1)); return; }
        if (id == kBtnNext) { switchStep((std::min)(3, step_ + 1)); return; }
        if (id == kBtnCopyPend) { copySelectedPendingSource(); return; }
        if (busy()) return;
        switch (id) {
            case kBtnRefresh:
            case kBtnPendRefresh:  startDiscovery(false); break;
            case kBtnBrowseDst:    if (auto d = folder(); !d.empty()) { set(kEditDst, d); planValid_ = false; updateButtons(); } break;
            case kBtnPreflight:    startPreflight(); break;
            case kBtnStartMig:     startMigration(); break;
            case kBtnResumeVerify: startResumeVerify(); break;
            case kBtnRollback:     startRollback(); break;
            case kBtnCleanupSrc:   startCleanupSource(); break;
            default: break;
        }
    }

    void notify(NMHDR* nm) override {
        if (!nm || populating_) return;
        int id = static_cast<int>(nm->idFrom);
        if (nm->code == LVN_ITEMCHANGED) {
            if (id == kListCand) {
                int s = selected(kListCand);
                if (s >= 0 && static_cast<size_t>(s) < candidates_.size() && s != selectedCand_) {
                    selectedCand_ = s; planValid_ = false; updateTargetHeader(); suggestDefaultDst(); updateButtons();
                }
            } else if (id == kListVol) {
                int s = selected(kListVol);
                if (s >= 0 && static_cast<size_t>(s) < volumes_.size() && hasValidCandIndex()) {
                    const auto& v = volumes_[static_cast<size_t>(s)];
                    if (v.eligibleTarget) {
                        auto base = util::JoinPath(v.rootPath, L"SysCleanMigrated");
                        set(kEditDst, util::JoinPath(base, SuggestedSubfolder(candidates_[static_cast<size_t>(selectedCand_)].kind)));
                        planValid_ = false; updateButtons();
                    }
                }
            } else if (id == kListPend) {
                int s = selected(kListPend);
                if (s >= 0 && static_cast<size_t>(s) < pending_.size()) {
                    selectedPend_ = s; showPendingDetail(pending_[static_cast<size_t>(s)]); updateButtons();
                }
            }
            return;
        }
        if (nm->code == LVN_COLUMNCLICK) {
            auto* lv = reinterpret_cast<NMLISTVIEW*>(nm);
            if (id == kListVol) {
                const bool asc = (volSortCol_ == lv->iSubItem) ? !volSortAsc_ : (lv->iSubItem != 3 && lv->iSubItem != 4);
                sortVolumes(lv->iSubItem, asc);
                renderVolumes();
            } else if (id == kListPend) {
                const bool asc = (pendSortCol_ == lv->iSubItem) ? !pendSortAsc_ : (lv->iSubItem != 5);
                sortPending(lv->iSubItem, asc);
                renderPending(true);
            }
            return;
        }
        if (nm->code == NM_DBLCLK) {
            if (id == kListCand && hasMigratable() && !busy()) {
                switchStep(1);
            } else if (id == kListVol && hasMigratable() && !busy()) {
                int s = selected(kListVol);
                if (s >= 0 && static_cast<size_t>(s) < volumes_.size() && volumes_[static_cast<size_t>(s)].eligibleTarget) {
                    SetFocus(ctl(kBtnPreflight));
                }
            }
            return;
        }
        if (nm->code == LVN_KEYDOWN) {
            auto* kd = reinterpret_cast<NMLVKEYDOWN*>(nm);
            const bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
            if (ctrl && kd->wVKey == 'C') {
                copyFromList(id);
            } else if (kd->wVKey == VK_F5 && !busy() && !smoke_) {
                startDiscovery(false);
            }
            return;
        }
        if (nm->code == NM_RCLICK) {
            showListContextMenu(id);
            return;
        }
    }

    void onLayout() override {
        fitListColumns(ctl(kListCand));
        fitListColumns(ctl(kListGuid));
        fitListColumns(ctl(kListVol));
        fitListColumns(ctl(kListPend));
    }

    void onAsyncFailed() override {
        KillTimer(hwnd, kMigTimerId);
        SendMessageW(ctl(kProgress), PBM_SETPOS, 0, 0);
        set(kLblFooter, sysclean::i18n::Text(L"后台操作失败，请重试。"));
        updateButtons();
    }

    bool message(UINT msg, WPARAM wp, LPARAM lp, LRESULT& out) override {
        if (msg == WM_TIMER && wp == kMigTimerId) { flushProgress(); out = 0; return true; }
        if (msg == WM_DESTROY) { KillTimer(hwnd, kMigTimerId); return false; }
        if (msg == WM_NOTIFY) {
            auto* nm = reinterpret_cast<NMHDR*>(lp);
            int id = nm ? static_cast<int>(nm->idFrom) : 0;
            if (nm && nm->code == NM_CUSTOMDRAW && (id == kListCand || id == kListVol || id == kListPend)) {
                out = handleCustomDraw(id, reinterpret_cast<NMLVCUSTOMDRAW*>(lp));
                return true;
            }
        }
        return false;
    }

private:
    struct ProgSnap { std::wstring text; int pos = 0; bool dirty = false; };
    bool smoke_ = false, populating_ = false, planValid_ = false;
    int step_ = 0, selectedCand_ = -1, selectedPend_ = -1;
    int volSortCol_ = 3;
    bool volSortAsc_ = false;
    int pendSortCol_ = 0;
    bool pendSortAsc_ = false;
    std::vector<int> candWidths_, guidWidths_, volWidths_, pendWidths_;
    std::vector<MigrationCandidate> candidates_;
    std::vector<MigrationGuidanceItem> guidance_;
    std::vector<MigrationVolumeInfo> volumes_;
    std::vector<MigrationJournal> pending_;
    std::vector<std::wstring> pendingErrors_;
    MigrationPlan plan_;
    std::wstring preflightInput_;
    std::mutex progMu_;
    ProgSnap prog_;

    void copyAndReport(const std::wstring& value) {
        if (value.empty()) {
            set(kLblFooter, sysclean::i18n::Text(L"当前没有可复制内容。"));
            return;
        }
        if (CopyMigText(hwnd, value)) {
            set(kLblFooter, sysclean::i18n::Text(L"已复制: ") + value);
        }
    }

    void copySelectedPendingSource() {
        if (selectedPend_ < 0 || static_cast<size_t>(selectedPend_) >= pending_.size()) return;
        copyAndReport(pending_[static_cast<size_t>(selectedPend_)].sourcePath);
    }

    void copyFromList(int id) {
        if (id == kListCand) {
            int s = selected(kListCand);
            if (s >= 0 && static_cast<size_t>(s) < candidates_.size()) copyAndReport(candidates_[static_cast<size_t>(s)].currentPath);
        } else if (id == kListGuid) {
            int s = selected(kListGuid);
            if (s >= 0 && static_cast<size_t>(s) < guidance_.size() && guidance_[static_cast<size_t>(s)].detected)
                copyAndReport(guidance_[static_cast<size_t>(s)].detectedPath);
        } else if (id == kListVol) {
            int s = selected(kListVol);
            if (s >= 0 && static_cast<size_t>(s) < volumes_.size()) copyAndReport(volumes_[static_cast<size_t>(s)].rootPath);
        } else if (id == kListPend) {
            copySelectedPendingSource();
        }
    }

    void showListContextMenu(int id) {
        std::vector<PopupItem> items;
        int sel = selected(id);
        if (id == kListCand) {
            const bool ok = sel >= 0 && static_cast<size_t>(sel) < candidates_.size();
            items = {
                {sysclean::i18n::Text(L"复制完整路径"), kCmdCandCopyPath, ok, false, false},
                {L"", 0, false, true, false},
                {sysclean::i18n::Text(L"恢复默认列宽"), kCmdCandResetCols, true, false, false}
            };
        } else if (id == kListGuid) {
            const bool ok = sel >= 0 && static_cast<size_t>(sel) < guidance_.size() && guidance_[static_cast<size_t>(sel)].detected;
            items = {
                {sysclean::i18n::Text(L"复制完整路径"), kCmdGuidCopyPath, ok, false, false},
                {L"", 0, false, true, false},
                {sysclean::i18n::Text(L"恢复默认列宽"), kCmdGuidResetCols, true, false, false}
            };
        } else if (id == kListVol) {
            const bool ok = sel >= 0 && static_cast<size_t>(sel) < volumes_.size();
            const bool hasGuid = ok && !volumes_[static_cast<size_t>(sel)].volumeGuid.empty();
            items = {
                {sysclean::i18n::Text(L"复制完整路径"), kCmdVolCopyRoot, ok, false, false},
                {sysclean::i18n::Text(L"复制卷 GUID"), kCmdVolCopyGuid, hasGuid, false, false},
                {L"", 0, false, true, false},
                {sysclean::i18n::Text(L"恢复默认列宽"), kCmdVolResetCols, true, false, false}
            };
        } else if (id == kListPend) {
            const bool ok = sel >= 0 && static_cast<size_t>(sel) < pending_.size();
            items = {
                {sysclean::i18n::Text(L"复制任务 ID"), kCmdPendCopyId, ok, false, false},
                {sysclean::i18n::Text(L"复制源路径"), kCmdPendCopySrc, ok, false, false},
                {sysclean::i18n::Text(L"复制目标路径"), kCmdPendCopyDst, ok, false, false},
                {L"", 0, false, true, false},
                {sysclean::i18n::Text(L"打开源目录"), kCmdPendOpenSrc, ok, false, false},
                {sysclean::i18n::Text(L"打开目标目录"), kCmdPendOpenDst, ok, false, false},
                {L"", 0, false, true, false},
                {sysclean::i18n::Text(L"恢复默认列宽"), kCmdPendResetCols, true, false, false}
            };
        } else {
            return;
        }
        POINT pt{};
        GetCursorPos(&pt);
        const UINT cmd = popupMenu(items, pt);
        switch (cmd) {
            case kCmdCandCopyPath:
                if (sel >= 0 && static_cast<size_t>(sel) < candidates_.size()) copyAndReport(candidates_[static_cast<size_t>(sel)].currentPath);
                break;
            case kCmdCandResetCols: ResetCols(ctl(kListCand), candWidths_, dpi); fitListColumns(ctl(kListCand)); break;
            case kCmdGuidCopyPath:
                if (sel >= 0 && static_cast<size_t>(sel) < guidance_.size()) copyAndReport(guidance_[static_cast<size_t>(sel)].detectedPath);
                break;
            case kCmdGuidResetCols: ResetCols(ctl(kListGuid), guidWidths_, dpi); fitListColumns(ctl(kListGuid)); break;
            case kCmdVolCopyRoot:
                if (sel >= 0 && static_cast<size_t>(sel) < volumes_.size()) copyAndReport(volumes_[static_cast<size_t>(sel)].rootPath);
                break;
            case kCmdVolCopyGuid:
                if (sel >= 0 && static_cast<size_t>(sel) < volumes_.size()) copyAndReport(volumes_[static_cast<size_t>(sel)].volumeGuid);
                break;
            case kCmdVolResetCols: ResetCols(ctl(kListVol), volWidths_, dpi); fitListColumns(ctl(kListVol)); break;
            case kCmdPendCopyId:
                if (sel >= 0 && static_cast<size_t>(sel) < pending_.size()) copyAndReport(pending_[static_cast<size_t>(sel)].journalId);
                break;
            case kCmdPendCopySrc:
                if (sel >= 0 && static_cast<size_t>(sel) < pending_.size()) copyAndReport(pending_[static_cast<size_t>(sel)].sourcePath);
                break;
            case kCmdPendCopyDst:
                if (sel >= 0 && static_cast<size_t>(sel) < pending_.size()) copyAndReport(pending_[static_cast<size_t>(sel)].targetPath);
                break;
            case kCmdPendOpenSrc:
                if (sel >= 0 && static_cast<size_t>(sel) < pending_.size() && !smoke_)
                    ShellExecuteW(hwnd, L"open", pending_[static_cast<size_t>(sel)].sourcePath.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                break;
            case kCmdPendOpenDst:
                if (sel >= 0 && static_cast<size_t>(sel) < pending_.size() && !smoke_)
                    ShellExecuteW(hwnd, L"open", pending_[static_cast<size_t>(sel)].targetPath.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                break;
            case kCmdPendResetCols: ResetCols(ctl(kListPend), pendWidths_, dpi); fitListColumns(ctl(kListPend)); break;
            default: break;
        }
    }

