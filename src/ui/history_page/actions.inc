    void SwitchView(int viewIdx) {
        vm_.activeView = viewIdx;
        highlight(ID_TAB_HISTORY, viewIdx == 0);
        highlight(ID_TAB_BACKUPS, viewIdx == 1);
        if (!smoke_) {
            set(ID_LBL_DIR, viewIdx == 0 ? (sysclean::i18n::Text(L"历史目录: ") + historyDir_) : (sysclean::i18n::Text(L"备份目录: ") + backupDir_));
        }
        SetGroupVisible({
            ID_HIST_DATE_LBL, ID_HIST_DATE, ID_HIST_ACTION_LBL, ID_HIST_ACTION,
            ID_HIST_STATUS_LBL, ID_HIST_STATUS, ID_HIST_SEARCH_LBL, ID_HIST_SEARCH,
            ID_HIST_RESET, ID_HIST_REFRESH, ID_HIST_SUMMARY, ID_HIST_LIST,
            ID_HIST_DET_LBL, ID_HIST_COPY, ID_HIST_DETAIL, ID_HIST_EXPORT, ID_HIST_RECYCLE, ID_HIST_CLEAR
        }, viewIdx == 0);
        SetGroupVisible({
            ID_BKP_SUMMARY, ID_BKP_OPENDIR, ID_BKP_INSPECT, ID_BKP_REFRESH, ID_BKP_LIST,
            ID_BKP_MODE_INFO, ID_BKP_MODE_KEYS, ID_BKP_MODE_RAW, ID_BKP_ORIGIN_HINT,
            ID_BKP_DETAIL, ID_BKP_IMPORT, ID_BKP_DELETE, ID_BKP_COPY, ID_BKP_RESULT_HINT
        }, viewIdx == 1);
    }

    void SetBackupMode(int mode) {
        vm_.backupMode = mode;
        highlight(ID_BKP_MODE_INFO, mode == 0);
        highlight(ID_BKP_MODE_KEYS, mode == 1);
        highlight(ID_BKP_MODE_RAW, mode == 2);
        RenderBackupDetails();
    }

    std::wstring ComboValueOrEmpty(int id) const {
        const auto& values = id==ID_HIST_ACTION ? vm_.distinctActions : vm_.distinctStatuses;
        const int idx = static_cast<int>(SendMessageW(ctl(id), CB_GETCURSEL, 0, 0));
        return idx>0 && static_cast<size_t>(idx-1)<values.size() ? values[static_cast<size_t>(idx-1)] : std::wstring{};
    }

    void RefillFacetCombos() {
        updating_ = true;
        auto fill = [&](int id, const std::wstring& allLabel, const std::vector<std::wstring>& vals, const std::wstring& keep) {
            HWND h = ctl(id);
            SendMessageW(h, CB_RESETCONTENT, 0, 0);
            SendMessageW(h, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(allLabel.c_str()));
            int sel = 0;
            for (size_t i = 0; i < vals.size(); ++i) {
                SendMessageW(h, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(sysclean::i18n::Display(vals[i]).c_str()));
                if (!keep.empty() && util::EqualsI(vals[i], keep)) sel = static_cast<int>(i + 1);
            }
            SendMessageW(h, CB_SETCURSEL, static_cast<WPARAM>(sel), 0);
        };
        fill(ID_HIST_ACTION, sysclean::i18n::Text(L"全部类型"), vm_.distinctActions, vm_.actionFilter);
        fill(ID_HIST_STATUS, sysclean::i18n::Text(L"全部状态"), vm_.distinctStatuses, vm_.statusFilter);
        updating_ = false;
    }

    void ReadFiltersAndApply() {
        vm_.dateRangeIndex = std::max(0, static_cast<int>(SendMessageW(ctl(ID_HIST_DATE), CB_GETCURSEL, 0, 0)));
        vm_.actionFilter = ComboValueOrEmpty(ID_HIST_ACTION);
        vm_.statusFilter = ComboValueOrEmpty(ID_HIST_STATUS);
        vm_.searchText = util::Trim(text(ID_HIST_SEARCH));
        ApplyAndRenderHistory();
    }

    void ResetHistoryFilters() {
        updating_ = true;
        vm_.ResetFilters();
        SendMessageW(ctl(ID_HIST_DATE), CB_SETCURSEL, 0, 0);
        SendMessageW(ctl(ID_HIST_ACTION), CB_SETCURSEL, 0, 0);
        SendMessageW(ctl(ID_HIST_STATUS), CB_SETCURSEL, 0, 0);
        set(ID_HIST_SEARCH, L"");
        updating_ = false;
        ApplyAndRenderHistory();
    }

    void ApplyAndRenderHistory() {
        OperationHistory h(historyDir_);
        vm_.ApplyFilter(h, util::NowUnixSeconds());
        RenderHistoryRows();
    }

    void RenderHistoryRows() {
        updating_ = true;
        HWND lv = ctl(ID_HIST_LIST);
        SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
        clear(ID_HIST_LIST);
        for (const auto& r : vm_.filteredRecords) {
            row(ID_HIST_LIST, {
                r.timestampLocal.empty() ? FormatUnixLocal(r.timestampUnix) : r.timestampLocal,
                sysclean::i18n::Display(r.action), r.target, sysclean::i18n::Display(r.status), util::FormatCount(static_cast<size_t>(r.itemCount)),
                util::FormatBytes(r.bytesFreed), util::FormatBytes(r.bytesRecycled),
                r.backupFile.empty() ? sysclean::i18n::Text(L"无") : util::GetFileName(r.backupFile), r.id
            });
        }
        if (vm_.selectedHistoryIdx >= 0 && vm_.selectedHistoryIdx < static_cast<int>(vm_.filteredRecords.size())) {
            ListView_SetItemState(lv, vm_.selectedHistoryIdx, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
            ListView_EnsureVisible(lv, vm_.selectedHistoryIdx, FALSE);
        }
        SetHeaderSortIndicator(lv, vm_.histSortCol, vm_.histSortAsc);
        SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
        fitListColumns(lv);
        InvalidateRect(lv, nullptr, FALSE);
        updating_ = false;
        set(ID_HIST_SUMMARY, vm_.BuildHistorySummary());
        set(ID_HIST_DETAIL, ToCrLf(vm_.BuildHistoryDetails(vm_.selectedHistoryIdx)));
        UpdateHistoryActionState();
    }

    void RenderBackups() {
        vm_.SortBackups(vm_.bkpSortCol, vm_.bkpSortAsc, true);
        updating_ = true;
        HWND lv = ctl(ID_BKP_LIST);
        SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
        clear(ID_BKP_LIST);
        size_t unknownCount = 0;
        for (const auto& b : vm_.backups) {
            if (!b.trustedOrigin && b.parseError.empty() && !b.hasUnsafeDirectives) ++unknownCount;
            row(ID_BKP_LIST, {
                b.fileName, FormatUnixLocal(b.lastWriteUnix), util::FormatBytes(b.fileSizeBytes),
                util::FormatCount(b.keyCount) + L"/" + util::FormatCount(b.valueCount),
                HistoryViewModel::FormatBackupStatus(b), ShortDigest(b.sha256Hex)
            });
        }
        if (vm_.backups.empty()) vm_.selectedBackupIdx = -1;
        else if (vm_.selectedBackupIdx < 0 || vm_.selectedBackupIdx >= static_cast<int>(vm_.backups.size())) vm_.selectedBackupIdx = 0;
        if (vm_.selectedBackupIdx >= 0) {
            ListView_SetItemState(lv, vm_.selectedBackupIdx, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
            ListView_EnsureVisible(lv, vm_.selectedBackupIdx, FALSE);
        }
        SetHeaderSortIndicator(lv, vm_.bkpSortCol, vm_.bkpSortAsc);
        SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
        fitListColumns(lv);
        InvalidateRect(lv, nullptr, FALSE);
        updating_ = false;
        std::wstring sum = sysclean::i18n::Text(L"共发现 ") + util::FormatCount(vm_.backups.size()) + sysclean::i18n::Text(L" 个注册表备份文件");
        if (unknownCount > 0) sum += sysclean::i18n::Text(L" · 注意: ") + util::FormatCount(unknownCount) + sysclean::i18n::Text(L" 个来源未知（导入需二次确认）");
        set(ID_BKP_SUMMARY, sum);
        RenderBackupDetails();
    }

    void RenderBackupDetails() {
        if (vm_.selectedBackupIdx >= 0 && vm_.selectedBackupIdx < static_cast<int>(vm_.backups.size())) {
            set(ID_BKP_ORIGIN_HINT, HistoryViewModel::BuildBackupOriginHint(vm_.backups[static_cast<size_t>(vm_.selectedBackupIdx)]));
        } else {
            set(ID_BKP_ORIGIN_HINT, L"");
        }
        set(ID_BKP_DETAIL, ToCrLf(vm_.BuildBackupDetailText()));
        UpdateBackupActionState();
    }

    void ReloadHistoryAsync() {
        if (busy()) return;
        SetActionsEnabled(false);
        set(ID_STATUS, sysclean::i18n::Text(L"正在异步加载操作历史日志..."));
        auto recs = std::make_shared<std::vector<HistoryRecord>>();
        auto skipped = std::make_shared<size_t>(0);
        auto err = std::make_shared<std::wstring>();
        auto ok = std::make_shared<bool>(false);
        std::wstring dir = historyDir_;
        async([recs, skipped, err, ok, dir] {
            OperationHistory hist(dir);
            *ok = hist.LoadAll(*recs, *skipped, *err);
        }, [this, recs, skipped, err, ok] {
            SetActionsEnabled(true);
            if (*ok) {
                vm_.allRecords = std::move(*recs);
                vm_.skippedCorruptLines = *skipped;
                vm_.RefreshFacets();
                RefillFacetCombos();
                ApplyAndRenderHistory();
                set(ID_STATUS, sysclean::i18n::Text(L"历史记录加载完成，共 ") + util::FormatCount(vm_.allRecords.size()) + sysclean::i18n::Text(L" 条。"));
            } else {
                set(ID_STATUS, sysclean::i18n::Text(L"加载历史失败: ") + (*err));
            }
        });
    }

    void ExportCsvAction() {
        if (smoke_) { set(ID_STATUS, sysclean::i18n::Text(L"冒烟模式：已模拟 CSV 导出，不写入磁盘")); return; }
        if (busy()) return;
        if (vm_.filteredRecords.empty()) { info(sysclean::i18n::Text(L"当前筛选结果为空，没有可导出的历史记录。")); return; }
        std::wstring path = PickCsvSavePath(hwnd);
        if (path.empty()) return;
        SetActionsEnabled(false);
        set(ID_STATUS, sysclean::i18n::Text(L"正在异步导出 CSV..."));
        auto rows = vm_.filteredRecords;
        auto err = std::make_shared<std::wstring>();
        auto ok = std::make_shared<bool>(false);
        async([rows, path, err, ok] {
            *ok = OperationHistory::ExportCsv(rows, path, *err);
        }, [this, rows, path, err, ok] {
            SetActionsEnabled(true);
            if (*ok) {
                RecordOperation(L"导出历史", path, L"成功", rows.size(), 0, 0, L"已导出筛选后的操作历史 CSV");
                set(ID_STATUS, sysclean::i18n::Text(L"已导出 CSV: ") + path);
                info(sysclean::i18n::Text(L"导出成功：\n") + path);
            } else {
                set(ID_STATUS, sysclean::i18n::Text(L"导出失败: ") + (*err));
                info(sysclean::i18n::Text(L"导出 CSV 失败：\n") + (*err));
            }
        });
    }

    void ClearHistoryAction() {
        if (smoke_) { set(ID_STATUS, sysclean::i18n::Text(L"冒烟模式：不清除真实历史记录")); return; }
        if (busy()) return;
        if (!confirm(sysclean::i18n::Text(L"确定要清除所有 SysClean 月度历史记录文件吗？\n\n注意：此操作仅清除历史日志，不会删除任何已清理的文件或注册表备份文件。清除后，备份可能因缺少历史摘要而显示为未知来源。"))) return;
        SetActionsEnabled(false);
        set(ID_STATUS, sysclean::i18n::Text(L"正在清除历史日志..."));
        std::wstring dir = historyDir_;
        auto removed = std::make_shared<size_t>(0);
        auto err = std::make_shared<std::wstring>();
        auto ok = std::make_shared<bool>(false);
        async([dir, removed, err, ok] {
            OperationHistory hist(dir);
            *ok = hist.ClearHistory(*removed, *err);
        }, [this, removed, err, ok] {
            SetActionsEnabled(true);
            if (*ok) {
                vm_.allRecords.clear();
                vm_.filteredRecords.clear();
                vm_.skippedCorruptLines = 0;
                vm_.RefreshFacets();
                RefillFacetCombos();
                ApplyAndRenderHistory();
                set(ID_STATUS, sysclean::i18n::Text(L"已清除 ") + util::FormatCount(*removed) + sysclean::i18n::Text(L" 个历史日志文件（未删除备份或业务文件）。"));
            } else {
                set(ID_STATUS, sysclean::i18n::Text(L"清除历史失败: ") + (*err));
                info(sysclean::i18n::Text(L"清除历史失败：\n") + (*err));
            }
        });
    }

    void ReloadBackupsAsync() {
        if (busy()) return;
        SetActionsEnabled(false);
        set(ID_STATUS, sysclean::i18n::Text(L"正在异步扫描并校验注册表备份..."));
        auto listOut = std::make_shared<std::vector<BackupFileInfo>>();
        auto err = std::make_shared<std::wstring>();
        auto ok = std::make_shared<bool>(false);
        async([listOut, err, ok] {
            BackupManager mgr;
            *ok = mgr.Discover(*listOut, *err);
        }, [this, listOut, err, ok] {
            backupsLoaded_ = true;
            SetActionsEnabled(true);
            if (*ok) {
                vm_.backups = std::move(*listOut);
                RenderBackups();
                set(ID_STATUS, sysclean::i18n::Text(L"已发现 ") + util::FormatCount(vm_.backups.size()) + sysclean::i18n::Text(L" 个备份文件。"));
            } else {
                set(ID_STATUS, sysclean::i18n::Text(L"扫描备份失败: ") + (*err));
            }
        });
    }

    void InspectSelectedBackupAsync() {
        if (vm_.selectedBackupIdx < 0 || vm_.selectedBackupIdx >= static_cast<int>(vm_.backups.size())) return;
        if (smoke_) { RenderBackupDetails(); set(ID_STATUS, sysclean::i18n::Text(L"冒烟模式：已刷新演示备份详情")); return; }
        if (busy()) return;
        std::wstring path = vm_.backups[static_cast<size_t>(vm_.selectedBackupIdx)].filePath;
        int idx = vm_.selectedBackupIdx;
        SetActionsEnabled(false);
        set(ID_STATUS, sysclean::i18n::Text(L"正在检查备份文件与 SHA-256 摘要..."));
        auto outInfo = std::make_shared<BackupFileInfo>();
        auto err = std::make_shared<std::wstring>();
        auto ok = std::make_shared<bool>(false);
        async([path, outInfo, err, ok] {
            BackupManager mgr;
            *ok = mgr.InspectFile(path, *outInfo, *err);
        }, [this, idx, outInfo, err, ok] {
            SetActionsEnabled(true);
            if (*ok && idx >= 0 && idx < static_cast<int>(vm_.backups.size())) {
                vm_.backups[static_cast<size_t>(idx)] = std::move(*outInfo);
                RenderBackups();
                set(ID_STATUS, sysclean::i18n::Text(L"检查完成: ") + vm_.backups[static_cast<size_t>(idx)].fileName);
            } else {
                set(ID_STATUS, sysclean::i18n::Text(L"检查失败: ") + (*err));
                info(sysclean::i18n::Text(L"检查备份失败：\n") + (*err));
            }
        });
    }

    void OpenBackupDirAction() {
        if (smoke_) { set(ID_STATUS, sysclean::i18n::Text(L"冒烟模式：已模拟打开备份目录")); return; }
        if (vm_.selectedBackupIdx >= 0 && vm_.selectedBackupIdx < static_cast<int>(vm_.backups.size())) {
            std::wstring param = L"/select,\"" + vm_.backups[static_cast<size_t>(vm_.selectedBackupIdx)].filePath + L"\"";
            ShellExecuteW(hwnd, L"open", L"explorer.exe", param.c_str(), nullptr, SW_SHOWNORMAL);
        } else if (!backupDir_.empty()) {
            ShellExecuteW(hwnd, L"open", backupDir_.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        }
        set(ID_STATUS, sysclean::i18n::Text(L"已打开备份目录"));
    }

    static void BuildImportConfirmDialog(const BackupImportConfirmRequest* req,
                                         std::wstring& outBody,
                                         std::wstring& outTitle,
                                         UINT& outFlags) {
        const auto& b = *req->info;
        if (req->requiresUnknownOriginConfirm) {
            std::wstring msg = sysclean::i18n::Text(L"【二次安全确认 — 未知来源备份】\n\n");
            msg += sysclean::i18n::Text(L"文件: ") + b.fileName + L"\n";
            msg += L"SHA-256: " + (b.sha256Hex.empty() ? sysclean::i18n::Text(L"未知") : b.sha256Hex) + L"\n\n";
            if (!req->warning.empty()) msg += req->warning + L"\n\n";
            msg += sysclean::i18n::Text(L"此文件的 SHA-256 摘要未出现在 SysClean 操作历史中，无法确认来源可靠性。\n");
            msg += sysclean::i18n::Text(L"仍要继续导入（并先创建新的回滚备份）吗？");
            outBody = std::move(msg);
            outTitle = sysclean::i18n::Text(L"SysClean — 未知来源备份二次确认");
            outFlags = MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2;
            return;
        }
        std::wstring msg = sysclean::i18n::Text(L"【确认安全导入注册表备份】\n\n");
        msg += sysclean::i18n::Text(L"文件: ") + b.fileName + L"\n";
        msg += sysclean::i18n::Text(L"受影响键数: ") + util::FormatCount(b.keyCount) + sysclean::i18n::Text(L"    值数: ") + util::FormatCount(b.valueCount) + L"\n";
        msg += sysclean::i18n::Text(L"来源状态: ") + HistoryViewModel::FormatBackupStatus(b) + L"\n\n";
        if (!req->summary.empty()) msg += req->summary + L"\n\n";
        if (!req->warning.empty()) msg += sysclean::i18n::Text(L"警告: ") + req->warning + L"\n\n";
        msg += sysclean::i18n::Text(L"导入前 SysClean 会强制生成当前注册表状态的回滚备份。\n是否继续？");
        outBody = std::move(msg);
        outTitle = sysclean::i18n::Text(L"SysClean — 确认导入备份");
        outFlags = MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2;
    }

    void ImportSelectedBackupAction() {
        if (vm_.selectedBackupIdx < 0 || vm_.selectedBackupIdx >= static_cast<int>(vm_.backups.size())) return;
        const auto& sel = vm_.backups[static_cast<size_t>(vm_.selectedBackupIdx)];
        if (!HistoryViewModel::CanImportBackup(sel)) {
            info(sysclean::i18n::Text(L"该备份未通过安全校验，禁止导入：\n") + HistoryViewModel::BuildBackupOriginHint(sel));
            return;
        }
        if (smoke_) {
            set(ID_STATUS, sysclean::i18n::Text(L"冒烟模式：不执行真实注册表导入"));
            return;
        }
        if (busy()) return;
        std::wstring path = sel.filePath;
        std::wstring name = sel.fileName;
        SetActionsEnabled(false);
        set(ID_STATUS, sysclean::i18n::Text(L"正在校验并等待确认导入: ") + name);
        auto resOut = std::make_shared<BackupImportResult>();
        auto uiConfirm = [this](const BackupImportConfirmRequest& req) -> bool {
            auto pkt = std::make_shared<ImportConfirmPacket>(&req);
            {
                std::lock_guard<std::mutex> lk(importConfirmMu_);
                activeImportConfirm_ = pkt;
            }
            struct PacketGuard {
                std::mutex& mu;
                std::shared_ptr<ImportConfirmPacket>& active;
                std::shared_ptr<ImportConfirmPacket> pkt;
                ~PacketGuard() {
                    {
                        std::lock_guard<std::mutex> pktLk(pkt->mu);
                        pkt->cancelled.store(true);
                        pkt->req = nullptr;
                    }
                    std::lock_guard<std::mutex> lk(mu);
                    if (active == pkt) active.reset();
                }
            } guard{importConfirmMu_, activeImportConfirm_, pkt};

            while (!cancel.load() && !isClosing() && IsWindow(hwnd)) {
                if (pkt->done.load()) return pkt->accepted.load();
                if (pkt->started.load()) {
                    if (pkt->ev) WaitForSingleObject(pkt->ev, 200);
                    else Sleep(50);
                    continue;
                }
                DWORD_PTR res = 0;
                LRESULT sent = SendMessageTimeoutW(
                    hwnd, kMsgImportConfirm, 0, reinterpret_cast<LPARAM>(&req),
                    SMTO_ABORTIFHUNG | SMTO_NORMAL, 200, &res);
                if (sent != 0) {
                    return pkt->done.load() ? pkt->accepted.load() : (res == 1);
                }
                if (GetLastError() != ERROR_TIMEOUT) {
                    return false;
                }
            }
            return false;
        };
        async([path, resOut, uiConfirm] {
            BackupManager mgr;
            *resOut = mgr.ImportBackup(path, uiConfirm, uiConfirm);
        }, [this, path, name, resOut] {
            SetActionsEnabled(true);
            std::wstring text = HistoryViewModel::BuildImportResultText(*resOut, name);
            set(ID_BKP_DETAIL, ToCrLf(text));
            if (resOut->succeeded) {
                RecordOperation(L"导入备份", path, L"成功", resOut->valuesApplied, 0, 0,
                                L"已处理键数=" + util::FormatCount(resOut->keysProcessed) +
                                L", 跳过值数=" + util::FormatCount(resOut->valuesSkipped),
                                resOut->rollbackBackupFile);
                set(ID_BKP_RESULT_HINT, sysclean::i18n::Text(L"回滚备份: ") + resOut->rollbackBackupFile);
                set(ID_STATUS, sysclean::i18n::Text(L"导入成功，已生成回滚备份。"));
                info(text);
                ReloadBackupsAsync();
            } else if (resOut->cancelled) {
                set(ID_BKP_RESULT_HINT, sysclean::i18n::Text(L"已取消导入"));
                set(ID_STATUS, sysclean::i18n::Text(L"已取消导入: ") + name);
            } else {
                RecordOperation(L"导入备份", path, L"失败", 0, 0, 0, resOut->error, resOut->rollbackBackupFile);
                set(ID_BKP_RESULT_HINT, sysclean::i18n::Text(L"导入失败"));
                set(ID_STATUS, sysclean::i18n::Text(L"导入失败: ") + resOut->error);
                info(text);
            }
        });
    }

    void DeleteSelectedBackupAction() {
        if (vm_.selectedBackupIdx < 0 || vm_.selectedBackupIdx >= static_cast<int>(vm_.backups.size())) return;
        const auto& sel = vm_.backups[static_cast<size_t>(vm_.selectedBackupIdx)];
        if (smoke_) { set(ID_STATUS, sysclean::i18n::Text(L"冒烟模式：不删除真实备份文件")); return; }
        if (busy()) return;
        if (!confirm(sysclean::i18n::Text(L"确定要永久删除备份文件吗？\n\n") + sel.filePath + sysclean::i18n::Text(L"\n\n删除后无法通过此备份回滚。"))) return;
        std::wstring path = sel.filePath;
        std::wstring name = sel.fileName;
        SetActionsEnabled(false);
        set(ID_STATUS, sysclean::i18n::Text(L"正在删除备份..."));
        auto err = std::make_shared<std::wstring>();
        auto ok = std::make_shared<bool>(false);
        async([path, err, ok] {
            BackupManager mgr;
            *ok = mgr.DeleteBackup(path, *err);
        }, [this, path, name, err, ok] {
            SetActionsEnabled(true);
            if (*ok) {
                RecordOperation(L"删除备份", path, L"成功", 1, 0, 0, L"用户确认删除注册表备份");
                set(ID_STATUS, sysclean::i18n::Text(L"已删除备份: ") + name);
                ReloadBackupsAsync();
            } else {
                RecordOperation(L"删除备份", path, L"失败", 0, 0, 0, *err);
                set(ID_STATUS, sysclean::i18n::Text(L"删除备份失败: ") + (*err));
                info(sysclean::i18n::Text(L"删除备份失败：\n") + (*err));
            }
        });
    }
