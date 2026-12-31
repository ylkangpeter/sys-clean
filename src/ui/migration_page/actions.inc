    void sortVolumes(int col, bool asc) {
        volSortCol_ = col;
        volSortAsc_ = asc;
        auto cmp = [](const std::wstring& a, const std::wstring& b) { return _wcsicmp(a.c_str(), b.c_str()); };
        std::stable_sort(volumes_.begin(), volumes_.end(), [&](const MigrationVolumeInfo& a, const MigrationVolumeInfo& b) {
            int c = 0;
            switch (col) {
                case 0: c = cmp(a.rootPath, b.rootPath); break;
                case 1: c = cmp(a.label, b.label); break;
                case 2: c = cmp(a.fileSystem, b.fileSystem); break;
                case 3: c = (a.freeBytes < b.freeBytes) ? -1 : (a.freeBytes > b.freeBytes ? 1 : 0); break;
                case 4: c = (a.totalBytes < b.totalBytes) ? -1 : (a.totalBytes > b.totalBytes ? 1 : 0); break;
                case 5: c = (a.eligibleTarget == b.eligibleTarget) ? 0 : (a.eligibleTarget ? 1 : -1); break;
                case 6: c = cmp(a.volumeGuid, b.volumeGuid); break;
                default: c = 0; break;
            }
            return asc ? (c < 0) : (c > 0);
        });
    }

    void sortPending(int col, bool asc) {
        std::wstring keepId;
        if (selectedPend_ >= 0 && static_cast<size_t>(selectedPend_) < pending_.size()) {
            keepId = pending_[static_cast<size_t>(selectedPend_)].journalId;
        }
        pendSortCol_ = col;
        pendSortAsc_ = asc;
        auto cmp = [](const std::wstring& a, const std::wstring& b) { return _wcsicmp(a.c_str(), b.c_str()); };
        std::stable_sort(pending_.begin(), pending_.end(), [&](const MigrationJournal& a, const MigrationJournal& b) {
            int c = 0;
            switch (col) {
                case 0: c = cmp(a.journalId, b.journalId); break;
                case 1: c = cmp(MigrationEngine::KindDisplayName(a.kind), MigrationEngine::KindDisplayName(b.kind)); break;
                case 2: c = cmp(MigrationEngine::PhaseDisplayName(a.phase), MigrationEngine::PhaseDisplayName(b.phase)); break;
                case 3: c = cmp(a.sourcePath, b.sourcePath); break;
                case 4: c = cmp(a.targetPath, b.targetPath); break;
                case 5: c = (a.totalBytes < b.totalBytes) ? -1 : (a.totalBytes > b.totalBytes ? 1 : 0); break;
                default: c = 0; break;
            }
            return asc ? (c < 0) : (c > 0);
        });
        if (!keepId.empty()) {
            for (size_t i = 0; i < pending_.size(); ++i) {
                if (pending_[i].journalId == keepId) { selectedPend_ = static_cast<int>(i); break; }
            }
        }
    }

    void renderVolumes() {
        const bool prevPop = populating_;
        populating_ = true;
        HWND lv = ctl(kListVol);
        SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
        clear(kListVol);
        for (const auto& v : volumes_) {
            std::wstring el = v.eligibleTarget ? sysclean::i18n::Text(L"可选 (NTFS 数据盘)")
                            : v.isSystemDrive ? sysclean::i18n::Text(L"系统盘（默认禁止）") : sysclean::i18n::Text(L"非固定 NTFS 分区");
            row(kListVol, {v.rootPath, v.label, v.fileSystem, util::FormatBytes(v.freeBytes),
                           util::FormatBytes(v.totalBytes), el, v.volumeGuid});
        }
        SetSortArrow(lv, volSortCol_, volSortAsc_);
        SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
        fitListColumns(lv);
        InvalidateRect(lv, nullptr, FALSE);
        populating_ = prevPop;
    }

    void renderPending(bool preservePendDetail) {
        const bool prevPop = populating_;
        populating_ = true;
        HWND lv = ctl(kListPend);
        SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
        clear(kListPend);
        for (const auto& j : pending_)
            row(kListPend, {j.journalId, MigrationEngine::KindDisplayName(j.kind),
                            MigrationEngine::PhaseDisplayName(j.phase), j.sourcePath, j.targetPath,
                            util::FormatBytes(j.totalBytes) + L" / " + std::to_wstring(j.totalFiles)});
        SetSortArrow(lv, pendSortCol_, pendSortAsc_);
        if (pending_.empty()) selectedPend_ = -1;
        else if (selectedPend_ < 0 || static_cast<size_t>(selectedPend_) >= pending_.size()) selectedPend_ = 0;
        if (selectedPend_ >= 0) {
            ListView_SetItemState(lv, selectedPend_, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
            ListView_EnsureVisible(lv, selectedPend_, FALSE);
            if (!preservePendDetail) showPendingDetail(pending_[static_cast<size_t>(selectedPend_)]);
        } else if (!preservePendDetail && pendingErrors_.empty()) {
            set(kEditPendDetail, sysclean::i18n::Text(L"当前没有中断或待处理的迁移任务。"));
        }
        SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
        fitListColumns(lv);
        InvalidateRect(lv, nullptr, FALSE);
        populating_ = prevPop;
    }

    void showIds(const std::vector<int>& ids, bool vis) {
        for (int id : ids) ShowWindow(ctl(id), vis ? SW_SHOW : SW_HIDE);
    }

    void switchStep(int s) {
        s = std::clamp(s, 0, 3);
        if (s == 2 && (!planValid_ || !plan_.ok)) {
            set(kLblFooter, sysclean::i18n::Text(L"请先选择可迁移项并通过当前目标的预检。"));
            return;
        }
        step_ = s;
        showIds({kLblCandTitle, kListCand, kLblGuidTitle, kListGuid, kBtnRefresh}, step_ == 0);
        showIds({kLblTargetInfo, kListVol, kLblDst, kEditDst, kBtnBrowseDst, kBtnPreflight, kEditPlan}, step_ == 1);
        showIds({kLblExecHint, kBtnStartMig, kProgress, kLblProgText, kEditExecLog}, step_ == 2);
        showIds({kLblPendTitle, kBtnPendRefresh, kListPend, kBtnResumeVerify, kBtnRollback, kBtnCleanupSrc, kBtnCopyPend, kEditPendDetail}, step_ == 3);
        for(int i=0;i<4;++i) highlight(kBtnStep1+i,step_==i);
        updateButtons();
    }

    bool hasValidCandIndex() const { return selectedCand_ >= 0 && static_cast<size_t>(selectedCand_) < candidates_.size(); }
    bool hasMigratable() const { return hasValidCandIndex() && candidates_[static_cast<size_t>(selectedCand_)].canMigrate; }

    void updateButtons() {
        bool b = busy(), hp = selectedPend_ >= 0 && static_cast<size_t>(selectedPend_) < pending_.size();
        EnableWindow(ctl(kBtnRefresh), !b && !smoke_);
        EnableWindow(ctl(kBtnPendRefresh), !b && !smoke_);
        EnableWindow(ctl(kListCand), !b);
        EnableWindow(ctl(kListVol), !b);
        EnableWindow(ctl(kListPend), !b);
        EnableWindow(ctl(kBtnStep1), !b);
        EnableWindow(ctl(kBtnStep4), !b);
        EnableWindow(ctl(kBtnBrowseDst), !b && hasMigratable());
        EnableWindow(ctl(kEditDst), !b && hasMigratable());
        EnableWindow(ctl(kBtnPreflight), !b && !smoke_ && hasMigratable());
        EnableWindow(ctl(kBtnStep2), !b && (hasMigratable() || step_ == 1));
        EnableWindow(ctl(kBtnStep3), !b && planValid_ && plan_.ok);
        EnableWindow(ctl(kBtnStartMig), !b && !smoke_ && planValid_ && plan_.ok);
        EnableWindow(ctl(kBtnCancelMig), b);
        if (!b) set(kBtnCancelMig, sysclean::i18n::Text(L"取消任务"));
        EnableWindow(ctl(kBtnPrev), !b && step_ > 0);
        EnableWindow(ctl(kBtnNext), !b && step_ < 3 && (step_ != 0 || hasMigratable()) &&
                     (step_ != 1 || (planValid_ && plan_.ok)));
        EnableWindow(ctl(kBtnResumeVerify), !b && !smoke_ && hp && CanResumeJournal(pending_[static_cast<size_t>(selectedPend_)]));
        EnableWindow(ctl(kBtnRollback), !b && !smoke_ && hp && CanRollbackJournal(pending_[static_cast<size_t>(selectedPend_)]));
        EnableWindow(ctl(kBtnCleanupSrc), !b && !smoke_ && hp && CanCleanupJournal(pending_[static_cast<size_t>(selectedPend_)]));
        EnableWindow(ctl(kBtnCopyPend), hp);
        if (!b && !smoke_ && step_ == 0 && !hasMigratable()) {
            std::wstring why = hasValidCandIndex() ? candidates_[static_cast<size_t>(selectedCand_)].statusText : L"";
            if (why.empty() && hasValidCandIndex()) why = DetectStateText(candidates_[static_cast<size_t>(selectedCand_)].state);
            set(kLblFooter, why.empty() ? sysclean::i18n::Text(L"请选择可迁移候选项后继续。") :
                sysclean::i18n::Text(L"无法迁移：") + why);
        } else if (!b && !smoke_ && step_ == 0 && hasMigratable()) {
            set(kLblFooter, sysclean::i18n::Text(L"已选择可迁移项，点击“下一步”或双击进入目标与预检。"));
        } else if (!b && !smoke_ && step_ == 1 && !planValid_) {
            const bool anyEligibleVol = std::any_of(volumes_.begin(), volumes_.end(), [](const auto& v) { return v.eligibleTarget; });
            if (!volumes_.empty() && !anyEligibleVol) {
                set(kLblFooter, sysclean::i18n::Text(L"没有可用的目标分区（需要非系统固定 NTFS 分区）。"));
            } else {
                set(kLblFooter, sysclean::i18n::Text(L"请选择目标并运行预检；通过后才能继续。"));
            }
        }
    }

    void updateTargetHeader() {
        if (!hasValidCandIndex()) { set(kLblTargetInfo, sysclean::i18n::Text(L"请先在步骤 ① 选择一个可迁移的候选项。")); return; }
        const auto& c = candidates_[static_cast<size_t>(selectedCand_)];
        std::wstring s = sysclean::i18n::Text(L"当前选中：") + c.name + L"（" + c.currentPath + L" · " +
                         util::FormatBytes(c.estimatedBytes) + L" · " + DetectStateText(c.state) + L"）";
        if (!c.canMigrate) s += L" — " + (c.statusText.empty() ? DetectStateText(c.state) : c.statusText);
        set(kLblTargetInfo, s);
    }

    void suggestDefaultDst() {
        if (!hasValidCandIndex()) return;
        for (const auto& v : volumes_) {
            if (!v.eligibleTarget) continue;
            set(kEditDst, util::JoinPath(util::JoinPath(v.rootPath, L"SysCleanMigrated"),
                                         SuggestedSubfolder(candidates_[static_cast<size_t>(selectedCand_)].kind)));
            return;
        }
    }

    void pushProgress(const MigrationProgress& p) {
        std::wstring t = MigrationEngine::PhaseDisplayName(p.phase);
        if (!p.stageText.empty()) t += L" · " + p.stageText;
        if (p.bytesTotal) t += L" (" + util::FormatBytes(p.bytesDone) + L"/" + util::FormatBytes(p.bytesTotal) +
                               L"，" + std::to_wstring(p.filesDone) + L"/" + std::to_wstring(p.filesTotal) + L")";
        if (!p.currentPath.empty()) t += L" — " + p.currentPath;
        std::lock_guard<std::mutex> lk(progMu_);
        prog_.text = std::move(t); prog_.pos = static_cast<int>(std::clamp(p.progress01, 0.0, 1.0) * 1000.0); prog_.dirty = true;
    }

    void flushProgress() {
        ProgSnap s;
        { std::lock_guard<std::mutex> lk(progMu_); if (!prog_.dirty) return; s = prog_; prog_.dirty = false; }
        set(kLblProgText, s.text); set(kLblFooter, s.text);
        SendMessageW(ctl(kProgress), PBM_SETPOS, static_cast<WPARAM>(s.pos), 0);
    }

    void startDiscovery(bool isOpen, bool preservePendDetail = false) {
        if (smoke_ || busy()) return;
        struct Pack {
            std::vector<MigrationCandidate> cands;
            std::vector<MigrationGuidanceItem> guid;
            std::vector<MigrationVolumeInfo> vols;
            std::vector<MigrationJournal> pend;
            std::vector<std::wstring> pendErr;
        };
        auto pk = std::make_shared<Pack>();
        set(kLblFooter, sysclean::i18n::Text(L"正在检测可迁移目录、磁盘卷、大型组件与未完成任务..."));
        SetTimer(hwnd, kMigTimerId, 150, nullptr);
        async([this, pk]() {
                  MigrationEngine eng;
                  pk->vols = eng.ListVolumes(); pk->cands = eng.DiscoverCandidates();
                  pk->guid = eng.EstimateReadOnlyGuidance(cancel);
                  pk->pend = eng.LoadPendingJournals(&pk->pendErr);
              },
              [this, pk, isOpen, preservePendDetail]() {
                  KillTimer(hwnd, kMigTimerId);
                  volumes_ = std::move(pk->vols); candidates_ = std::move(pk->cands);
                  guidance_ = std::move(pk->guid); pending_ = std::move(pk->pend); pendingErrors_ = std::move(pk->pendErr);
                  populateAllLists(preservePendDetail);
                  if (isOpen && (!pending_.empty() || !pendingErrors_.empty())) {
                      switchStep(3);
                      std::wstring msg = sysclean::i18n::Text(L"检测到 ") + std::to_wstring(pending_.size()) +
                                         sysclean::i18n::Text(L" 条中断或待处理的迁移记录，已切换至「恢复与回滚」。");
                      for (const auto& e : pendingErrors_) msg += sysclean::i18n::Text(L"\r\n• 日志异常: ") + e;
                      set(kEditPendDetail, msg);
                      set(kLblFooter, sysclean::i18n::Text(L"发现待处理迁移任务，请先恢复校验、回滚或单独清理源目录。"));
                      if (!pendingErrors_.empty()) info(msg);
                  } else if (!preservePendDetail) {
                      set(kLblFooter, pending_.empty() ? sysclean::i18n::Text(L"检测完成，可选择目标项进入步骤 ②。")
                                                       : sysclean::i18n::Text(L"检测完成（含 ") + std::to_wstring(pending_.size()) + sysclean::i18n::Text(L" 条待处理记录）。"));
                  }
                  updateButtons();
              });
        updateButtons();
    }

    void populateAllLists(bool preservePendDetail) {
        populating_ = true;
        HWND lvCand = ctl(kListCand);
        SendMessageW(lvCand, WM_SETREDRAW, FALSE, 0);
        clear(kListCand); int firstReady = -1;
        for (size_t i = 0; i < candidates_.size(); ++i) {
            const auto& c = candidates_[i];
            std::wstring note = (c.hasPendingJournal ? sysclean::i18n::Text(L"[待处理] ") : L"") + c.configSource +
                                (c.statusText.empty() ? L"" : L" · " + c.statusText);
            row(kListCand, {c.name, c.currentPath, util::FormatBytes(c.estimatedBytes),
                            util::FormatCount(c.estimatedFiles), DetectStateText(c.state), note});
            if (firstReady < 0 && c.canMigrate) firstReady = static_cast<int>(i);
        }
        if (!hasValidCandIndex()) selectedCand_ = firstReady >= 0 ? firstReady : (candidates_.empty() ? -1 : 0);
        if (selectedCand_ >= 0)
            ListView_SetItemState(lvCand, selectedCand_, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        SendMessageW(lvCand, WM_SETREDRAW, TRUE, 0);
        fitListColumns(lvCand);
        InvalidateRect(lvCand, nullptr, FALSE);
        updateTargetHeader();

        HWND lvGuid = ctl(kListGuid);
        SendMessageW(lvGuid, WM_SETREDRAW, FALSE, 0);
        clear(kListGuid);
        for (const auto& g : guidance_)
            row(kListGuid, {g.name, g.detected ? g.detectedPath : sysclean::i18n::Text(L"未检测到"),
                            g.detected ? util::FormatBytes(g.estimatedBytes) : L"—", g.guidance});
        SendMessageW(lvGuid, WM_SETREDRAW, TRUE, 0);
        fitListColumns(lvGuid);
        InvalidateRect(lvGuid, nullptr, FALSE);

        sortVolumes(volSortCol_, volSortAsc_);
        renderVolumes();
        if (util::Trim(text(kEditDst)).empty()) suggestDefaultDst();

        sortPending(pendSortCol_, pendSortAsc_);
        renderPending(preservePendDetail);
        populating_ = false;
    }

    void startPreflight() {
        if (smoke_ || busy() || !hasMigratable()) return;
        std::wstring dst = util::Trim(text(kEditDst));
        if (dst.empty()) { info(sysclean::i18n::Text(L"请选择或输入目标迁移目录。")); return; }
        auto kind = candidates_[static_cast<size_t>(selectedCand_)].kind;
        auto planOut = std::make_shared<MigrationPlan>();
        set(kLblFooter, sysclean::i18n::Text(L"正在执行预检..."));
        SetTimer(hwnd, kMigTimerId, 150, nullptr);
        async([this, kind, dst, planOut]() { MigrationEngine e; *planOut = e.BuildPlan(kind, dst, cancel); },
              [this, planOut, dst]() {
                  KillTimer(hwnd, kMigTimerId);
                  plan_ = std::move(*planOut); planValid_ = plan_.ok;
                  preflightInput_ = dst;
                  std::wstring t = (plan_.ok ? sysclean::i18n::Text(L"【预检通过】可前往步骤 ③ 开始迁移。\r\n")
                                             : sysclean::i18n::Text(L"【预检未通过】") + plan_.error + L"\r\n") +
                                   sysclean::i18n::Text(L"源: ") + plan_.sourcePath + sysclean::i18n::Text(L"\r\n目标: ") + plan_.targetPath +
                                   sysclean::i18n::Text(L"\r\n大小: ") + util::FormatBytes(plan_.totalBytes) + sysclean::i18n::Text(L" | 文件: ") + util::FormatCount(plan_.totalFiles) +
                                   sysclean::i18n::Text(L"\r\n所需空间: ") + util::FormatBytes(plan_.requiredFreeBytes) +
                                   sysclean::i18n::Text(L" | 目标可用: ") + util::FormatBytes(plan_.targetFreeBytes) + L"\r\n";
                  if (plan_.skippedUnsupported + plan_.skippedLocked + plan_.skippedReparse +
                      plan_.skippedHardlink + plan_.skippedStreams + plan_.skippedCloud)
                      t += sysclean::i18n::Text(L"跳过特殊项: 不支持=") + std::to_wstring(plan_.skippedUnsupported) +
                           sysclean::i18n::Text(L" 锁定=") + std::to_wstring(plan_.skippedLocked) +
                           sysclean::i18n::Text(L" 重解析=") + std::to_wstring(plan_.skippedReparse) +
                           sysclean::i18n::Text(L" 硬链接=") + std::to_wstring(plan_.skippedHardlink) +
                           sysclean::i18n::Text(L" 备用流=") + std::to_wstring(plan_.skippedStreams) +
                           sysclean::i18n::Text(L" 云占位=") + std::to_wstring(plan_.skippedCloud) + L"\r\n";
                  if (plan_.restartRequired && !plan_.restartNote.empty()) t += sysclean::i18n::Text(L"重启说明: ") + plan_.restartNote + L"\r\n";
                  for (const auto& b : plan_.blockers) t += sysclean::i18n::Text(L"• [阻止] ") + b + L"\r\n";
                  for (const auto& w : plan_.warnings) t += sysclean::i18n::Text(L"• [提示] ") + w + L"\r\n";
                  set(kEditPlan, t);
                  if (plan_.ok) {
                      set(kLblFooter, sysclean::i18n::Text(L"预检通过: ") + util::FormatBytes(plan_.totalBytes) + L" / " +
                                      util::FormatCount(plan_.totalFiles));
                  } else {
                      set(kLblFooter, sysclean::i18n::Text(L"预检未通过: ") +
                                      std::to_wstring(plan_.blockers.size()) + sysclean::i18n::Text(L" 项阻止"));
                  }
                  updateButtons();
              });
        updateButtons();
    }

    void startMigration() {
        if (smoke_ || busy() || !planValid_ || !plan_.ok || !hasMigratable() ||
            candidates_[static_cast<size_t>(selectedCand_)].kind != plan_.kind ||
            !util::EqualsI(util::Trim(text(kEditDst)), preflightInput_)) {
            planValid_ = false;
            set(kLblFooter, sysclean::i18n::Text(L"目标或候选项已更改，请重新运行预检。"));
            updateButtons();
            return;
        }
        std::wstring msg = sysclean::i18n::Text(L"确认迁移「") + MigrationEngine::KindDisplayName(plan_.kind) + sysclean::i18n::Text(L"」？\n\n• 源目录（完整保留）：") +
                           plan_.sourcePath + sysclean::i18n::Text(L"\n• 目标目录：") + plan_.targetPath + sysclean::i18n::Text(L"\n• 数据总量：") +
                           util::FormatBytes(plan_.totalBytes) + L"（" + util::FormatCount(plan_.totalFiles) +
                           sysclean::i18n::Text(L" 文件）\n\n流程：复制 → SHA-256 校验 → 切换配置，不会删除源目录。\n是否继续？");
        if (!confirm(msg)) return;
        MigrationPlan pCopy = plan_;
        auto resOut = std::make_shared<MigrationResult>();
        SendMessageW(ctl(kProgress), PBM_SETPOS, 0, 0);
        set(kLblProgText, sysclean::i18n::Text(L"正在准备迁移..."));
        set(kEditExecLog, sysclean::i18n::Text(L"迁移进行中；可点击“取消任务”安全中止（源目录不受影响）。"));
        SetTimer(hwnd, kMigTimerId, 150, nullptr);
        async([this, pCopy, resOut]() {
                  MigrationEngine e;
                  *resOut = e.ExecuteMigration(pCopy, cancel, [this](const MigrationProgress& p) { pushProgress(p); });
              },
              [this, pCopy, resOut]() {
                  KillTimer(hwnd, kMigTimerId);
                  std::wstring st = resOut->cancelled ? L"已取消" : (resOut->ok ? L"成功" : (resOut->hasConflict ? L"冲突" : L"失败"));
                  RecordOperation(L"数据迁移", pCopy.sourcePath + L" -> " + pCopy.targetPath, st,
                                  resOut->filesProcessed, 0, 0, resOut->message, resOut->journalPath);
                  std::wstring log = sysclean::i18n::Text(L"【迁移结果】") + sysclean::i18n::Display(st) + L"（" + MigrationEngine::PhaseDisplayName(resOut->phase) + L"）\r\n" +
                                     resOut->message + sysclean::i18n::Text(L"\r\n已处理: ") + util::FormatBytes(resOut->bytesProcessed) + L" / " +
                                     std::to_wstring(resOut->filesProcessed) + sysclean::i18n::Text(L" 文件 | 跳过: ") + std::to_wstring(resOut->filesSkipped) +
                                     sysclean::i18n::Text(L" | 冲突: ") + std::to_wstring(resOut->conflicts) + L"\r\n";
                  if (resOut->cancelled) log += sysclean::i18n::Text(L"取消不代表回滚；请在恢复与回滚中检查任务状态。\r\n");
                  if (!resOut->journalPath.empty()) log += sysclean::i18n::Text(L"日志: ") + resOut->journalPath + L"\r\n";
                  if (resOut->restartRequired && !resOut->restartNote.empty()) log += sysclean::i18n::Text(L"重启提示: ") + resOut->restartNote + L"\r\n";
                  for (const auto& d : resOut->details) log += L"• " + d + L"\r\n";
                  set(kEditExecLog, log); SendMessageW(ctl(kProgress), PBM_SETPOS, resOut->ok ? 1000 : 0, 0);
                  set(kLblProgText, resOut->message); set(kLblFooter, sysclean::i18n::Text(L"迁移流程结束：") + sysclean::i18n::Display(st));
                  planValid_ = false; updateButtons();
                  std::wstring doneMsg = resOut->ok
                      ? std::wstring(sysclean::i18n::Text(L"迁移已完成，源目录仍保留。\n\n如需清理源目录或回滚，请前往步骤 ④。")) +
                            (resOut->restartNote.empty() ? std::wstring() : sysclean::i18n::Text(L"\n\n提示：") + resOut->restartNote)
                      : sysclean::i18n::Text(L"迁移未完全成功：") + resOut->message;
                  info(doneMsg);
                  startDiscovery(false);
              });
        updateButtons();
    }

    void runPendingAction(const std::wstring& title, const std::wstring& histAction, bool isCleanup, bool isRollback) {
        if (smoke_ || busy() || selectedPend_ < 0 || static_cast<size_t>(selectedPend_) >= pending_.size()) return;
        const auto j = pending_[static_cast<size_t>(selectedPend_)];
        if (isCleanup && !CanCleanupJournal(j)) { info(sysclean::i18n::Text(L"仅在迁移已切换或已校验完成后才允许清理源目录。")); return; }
        if (isRollback && !confirm(sysclean::i18n::Text(L"【独立回滚确认】\n确定回滚「") + MigrationEngine::KindDisplayName(j.kind) +
                                   sysclean::i18n::Text(L"」？\n• 恢复配置至：") + j.sourcePath + sysclean::i18n::Text(L"\n• 目标目录不会自动删除：") + j.targetPath +
                                   sysclean::i18n::Text(L"\n\n回滚不会清理原文件。是否继续？"))) return;
        if (isCleanup && !confirm(sysclean::i18n::Text(L"【独立清理源目录确认】\n确定清理已验证任务的原源目录？\n• 源目录：") + j.sourcePath +
                                  sysclean::i18n::Text(L"\n• 目标目录：") + j.targetPath + sysclean::i18n::Text(L"\n• 大小：约 ") + util::FormatBytes(j.totalBytes) +
                                  sysclean::i18n::Text(L"\n\n⚠ 高风险操作：请确认目标目录已正常运行！"))) return;
        auto resOut = std::make_shared<MigrationResult>();
        set(kLblFooter, sysclean::i18n::Text(L"正在执行") + title + L" " + j.journalId + L"...");
        SetTimer(hwnd, kMigTimerId, 150, nullptr);
        async([this, j, isCleanup, isRollback, resOut]() {
                  MigrationEngine e;
                  auto cb = [this](const MigrationProgress& p) { pushProgress(p); };
                  *resOut = isRollback ? e.Rollback(j.journalId, cancel, cb)
                          : isCleanup  ? e.CleanupOriginals(j.journalId, true, cancel, cb)
                                       : e.ResumeVerification(j.journalId, cancel, cb);
              },
              [this, j, title, histAction, isCleanup, isRollback, resOut]() {
                  KillTimer(hwnd, kMigTimerId);
                  std::wstring st = resOut->cancelled ? L"已取消"
                                  : resOut->ok ? (isRollback ? L"已回滚" : isCleanup ? L"已清理源目录" : L"成功")
                                               : L"失败";
                  uint64_t freed = (isCleanup && resOut->ok) ? resOut->bytesProcessed : 0;
                  RecordOperation(histAction, isRollback || isCleanup ? j.sourcePath : j.targetPath,
                                  st, resOut->filesProcessed, freed, 0, resOut->message, resOut->journalPath);
                  std::wstring msg = title + L"：" + resOut->message + sysclean::i18n::Text(L"\r\n阶段: ") +
                                     MigrationEngine::PhaseDisplayName(resOut->phase) + sysclean::i18n::Text(L" | 已处理: ") +
                                     util::FormatBytes(resOut->bytesProcessed) + L" (" + std::to_wstring(resOut->filesProcessed) + sysclean::i18n::Text(L" 文件)");
                  if (resOut->restartRequired && !resOut->restartNote.empty()) msg += sysclean::i18n::Text(L"\r\n重启提示: ") + resOut->restartNote;
                  for (const auto& d : resOut->details) msg += L"\r\n• " + d;
                  set(kEditPendDetail, msg); set(kLblFooter, title + sysclean::i18n::Text(L"结束：") + resOut->message);
                  info(msg);
                  startDiscovery(false, true);
              });
        updateButtons();
    }

    void startResumeVerify() { runPendingAction(sysclean::i18n::Text(L"恢复校验"), L"迁移恢复校验", false, false); }
    void startRollback()     { runPendingAction(sysclean::i18n::Text(L"回滚迁移"), L"迁移回滚", false, true); }
    void startCleanupSource(){ runPendingAction(sysclean::i18n::Text(L"清理源目录"), L"迁移清理源目录", true, false); }

    void showPendingDetail(const MigrationJournal& j) {
        std::wstring d = sysclean::i18n::Text(L"任务 ID: ") + j.journalId + sysclean::i18n::Text(L" | 类型: ") + MigrationEngine::KindDisplayName(j.kind) +
                         sysclean::i18n::Text(L" | 阶段: ") + MigrationEngine::PhaseDisplayName(j.phase) + sysclean::i18n::Text(L"\r\n源: ") + j.sourcePath +
                         sysclean::i18n::Text(L"\r\n目标: ") + j.targetPath + sysclean::i18n::Text(L"\r\n配置已切换: ") + (j.settingsSwitched ? sysclean::i18n::Text(L"是") : sysclean::i18n::Text(L"否")) +
                         sysclean::i18n::Text(L" | 大小: ") + util::FormatBytes(j.totalBytes) + sysclean::i18n::Text(L" | 文件: ") + std::to_wstring(j.totalFiles) + L"\r\n";
        if (!j.restartNote.empty()) d += sysclean::i18n::Text(L"重启说明: ") + j.restartNote + L"\r\n";
        if (!j.lastError.empty()) d += sysclean::i18n::Text(L"上次错误: ") + j.lastError + L"\r\n";
        set(kEditPendDetail, d);
    }

    LRESULT handleCustomDraw(int idFrom, NMLVCUSTOMDRAW* cd) {
        if (!cd) return CDRF_DODEFAULT;
        if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
        if (cd->nmcd.dwDrawStage != CDDS_ITEMPREPAINT) return CDRF_DODEFAULT;
        const Palette& pal = palette();
        size_t i = static_cast<size_t>(cd->nmcd.dwItemSpec);
        cd->clrTextBk = pal.cardBg.ToColorRef();
        cd->clrText = pal.textPrimary.ToColorRef();
        if (idFrom == kListCand && i < candidates_.size()) {
            if (!candidates_[i].canMigrate) cd->clrText = pal.textMuted.ToColorRef();
            else if (candidates_[i].hasPendingJournal) cd->clrText = pal.moderate.ToColorRef();
        } else if (idFrom == kListVol && i < volumes_.size() && !volumes_[i].eligibleTarget) {
            cd->clrText = pal.textMuted.ToColorRef();
        } else if (idFrom == kListPend && i < pending_.size()) {
            auto ph = pending_[i].phase;
            if (ph == MigrationPhase::Conflict || ph == MigrationPhase::Failed)
                cd->clrText = pal.danger.ToColorRef();
            else if (ph == MigrationPhase::Switched || ph == MigrationPhase::Completed)
                cd->clrText = pal.safe.ToColorRef();
            else if (ph == MigrationPhase::Cancelled)
                cd->clrText = pal.moderate.ToColorRef();
        }
        return CDRF_NEWFONT;
    }
