constexpr UINT kMsgImportConfirm = WM_APP + 520;
constexpr size_t kMaxDisplayedKeys = 200;

struct ImportConfirmPacket {
    std::mutex mu;
    const BackupImportConfirmRequest* req = nullptr;
    std::atomic<bool> started{false};
    std::atomic<bool> cancelled{false};
    std::atomic<bool> done{false};
    std::atomic<bool> accepted{false};
    HANDLE ev = nullptr;

    explicit ImportConfirmPacket(const BackupImportConfirmRequest* r)
        : req(r), ev(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {}
    ~ImportConfirmPacket() {
        if (ev) CloseHandle(ev);
    }
};

enum CtlId : int {
    ID_TAB_HISTORY = 1001,
    ID_TAB_BACKUPS,
    ID_LBL_DIR,

    // View 0: history operations
    ID_HIST_DATE_LBL,
    ID_HIST_DATE,
    ID_HIST_ACTION_LBL,
    ID_HIST_ACTION,
    ID_HIST_STATUS_LBL,
    ID_HIST_STATUS,
    ID_HIST_SEARCH_LBL,
    ID_HIST_SEARCH,
    ID_HIST_RESET,
    ID_HIST_REFRESH,
    ID_HIST_SUMMARY,
    ID_HIST_LIST,
    ID_HIST_DET_LBL,
    ID_HIST_COPY,
    ID_HIST_DETAIL,
    ID_HIST_EXPORT,
    ID_HIST_RECYCLE,
    ID_HIST_CLEAR,

    // View 1: registry backups
    ID_BKP_SUMMARY,
    ID_BKP_OPENDIR,
    ID_BKP_INSPECT,
    ID_BKP_REFRESH,
    ID_BKP_LIST,
    ID_BKP_MODE_INFO,
    ID_BKP_MODE_KEYS,
    ID_BKP_MODE_RAW,
    ID_BKP_ORIGIN_HINT,
    ID_BKP_DETAIL,
    ID_BKP_IMPORT,
    ID_BKP_DELETE,
    ID_BKP_COPY,
    ID_BKP_RESULT_HINT,

    ID_STATUS
};

enum ContextCmd : UINT {
    CMD_HIST_COPY_TARGET = 5101,
    CMD_HIST_COPY_ID,
    CMD_HIST_COPY_BACKUP,
    CMD_HIST_RESET_COLS,
    CMD_BKP_INSPECT = 5201,
    CMD_BKP_COPY_PATH,
    CMD_BKP_COPY_SHA,
    CMD_BKP_OPEN_DIR,
    CMD_BKP_RESET_COLS
};

bool CopyTextToClipboard(HWND owner, const std::wstring& value) {
    if (value.empty()) return false;
    if (!OpenClipboard(owner)) return false;
    EmptyClipboard();
    const size_t bytes = (value.size() + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!mem) {
        CloseClipboard();
        return false;
    }
    void* dst = GlobalLock(mem);
    if (!dst) {
        GlobalFree(mem);
        CloseClipboard();
        return false;
    }
    memcpy(dst, value.c_str(), bytes);
    GlobalUnlock(mem);
    if (!SetClipboardData(CF_UNICODETEXT, mem)) {
        GlobalFree(mem);
        CloseClipboard();
        return false;
    }
    CloseClipboard();
    return true;
}

void ApplyStaticStyle(HWND h, LONG_PTR extra) {
    if (!h) return;
    SetWindowLongPtrW(h, GWL_STYLE, GetWindowLongPtrW(h, GWL_STYLE) | extra);
}

void RightAlignListColumns(HWND listView, std::initializer_list<int> cols) {
    if (!listView) return;
    for (int col : cols) {
        LVCOLUMNW lvc{};
        lvc.mask = LVCF_FMT;
        if (ListView_GetColumn(listView, col, &lvc)) {
            lvc.fmt = (lvc.fmt & ~LVCFMT_JUSTIFYMASK) | LVCFMT_RIGHT;
            ListView_SetColumn(listView, col, &lvc);
        }
    }
}

void SetHeaderSortIndicator(HWND listView, int sortCol, bool ascending) {
    HWND header = listView ? ListView_GetHeader(listView) : nullptr;
    if (!header) return;
    const int count = Header_GetItemCount(header);
    for (int i = 0; i < count; ++i) {
        HDITEMW hdi{};
        hdi.mask = HDI_FORMAT;
        if (!Header_GetItem(header, i, &hdi)) continue;
        hdi.fmt &= ~(HDF_SORTUP | HDF_SORTDOWN);
        if (i == sortCol) hdi.fmt |= ascending ? HDF_SORTUP : HDF_SORTDOWN;
        Header_SetItem(header, i, &hdi);
    }
}

void ResetListColumnWidths(HWND listView, const std::vector<int>& widths, int dpi) {
    if (!listView) return;
    for (size_t i = 0; i < widths.size(); ++i) {
        ListView_SetColumnWidth(listView, static_cast<int>(i), MulDiv(widths[i], dpi, 96));
    }
}

bool IsCanceledStatus(const std::wstring& status) {
    return status.find(L"取消") != std::wstring::npos ||
           util::ToLower(status).find(L"cancel") != std::wstring::npos;
}

bool IsFailureStatus(const std::wstring& status) {
    const std::wstring low = util::ToLower(status);
    return status.find(L"失败") != std::wstring::npos ||
           status.find(L"冲突") != std::wstring::npos ||
           low.find(L"fail") != std::wstring::npos ||
           low.find(L"conflict") != std::wstring::npos ||
           low.find(L"error") != std::wstring::npos;
}

bool IsPartialStatus(const std::wstring& status) {
    const std::wstring low = util::ToLower(status);
    return status.find(L"部分") != std::wstring::npos ||
           status.find(L"未完成") != std::wstring::npos ||
           low.find(L"partial") != std::wstring::npos ||
           low.find(L"warn") != std::wstring::npos;
}

bool IsSuccessStatus(const std::wstring& status) {
    const std::wstring low = util::ToLower(status);
    return status.find(L"成功") != std::wstring::npos ||
           status.find(L"完成") != std::wstring::npos ||
           status.find(L"已清理") != std::wstring::npos ||
           status.find(L"已回滚") != std::wstring::npos ||
           low.find(L"succeed") != std::wstring::npos ||
           low.find(L"complete") != std::wstring::npos ||
           low.find(L"success") != std::wstring::npos;
}

std::wstring ToCrLf(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size() + 32);
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == L'\n' && (i == 0 || s[i - 1] != L'\r')) out.push_back(L'\r');
        out.push_back(s[i]);
    }
    return out;
}

std::wstring FormatUnixLocal(uint64_t unixSec) {
    if (unixSec == 0) return L"-";
    ULARGE_INTEGER uli{};
    uli.QuadPart = (unixSec + 11644473600ULL) * 10000000ULL;
    FILETIME ftUtc{};
    ftUtc.dwLowDateTime = uli.LowPart;
    ftUtc.dwHighDateTime = uli.HighPart;
    SYSTEMTIME stUtc{}, stLocal{};
    if (!FileTimeToSystemTime(&ftUtc, &stUtc)) return L"-";
    if (!SystemTimeToTzSpecificLocalTime(nullptr, &stUtc, &stLocal)) stLocal = stUtc;
    wchar_t buf[32]{};
    swprintf(buf, 32, L"%04u-%02u-%02u %02u:%02u:%02u",
             stLocal.wYear, stLocal.wMonth, stLocal.wDay,
             stLocal.wHour, stLocal.wMinute, stLocal.wSecond);
    return buf;
}

std::wstring NormalizeCsvPath(std::wstring path) {
    path = util::Trim(path);
    if (!path.empty() && !util::EndsWithI(path, L".csv")) path += L".csv";
    return path;
}

std::wstring ShortDigest(const std::wstring& sha256Hex) {
    if (sha256Hex.empty()) return L"-";
    return sha256Hex.size() > 14 ? (sha256Hex.substr(0, 14) + L"...") : sha256Hex;
}

std::wstring PickCsvSavePath(HWND owner) {
    std::wstring result;
    IFileSaveDialog* dlg = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileSaveDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg))) && dlg) {
        COMDLG_FILTERSPEC filters[] = {
            {sysclean::i18n::Text(L"CSV 文件 (*.csv)"), L"*.csv"},
            {sysclean::i18n::Text(L"所有文件 (*.*)"), L"*.*"}
        };
        dlg->SetTitle(sysclean::i18n::Text(L"导出操作历史为 CSV"));
        dlg->SetFileTypes(2, filters);
        dlg->SetDefaultExtension(L"csv");
        dlg->SetFileName(L"SysClean_History.csv");
        dlg->SetOptions(FOS_OVERWRITEPROMPT | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
        if (SUCCEEDED(dlg->Show(owner))) {
            IShellItem* item = nullptr;
            if (SUCCEEDED(dlg->GetResult(&item)) && item) {
                PWSTR path = nullptr;
                if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) {
                    result = NormalizeCsvPath(path);
                    CoTaskMemFree(path);
                }
                item->Release();
            }
        }
        dlg->Release();
    }
    return result;
}

// Pure view-model supporting both HistoryWindow and deterministic regression testing.
struct HistoryViewModel {
    std::vector<HistoryRecord> allRecords;
    std::vector<HistoryRecord> filteredRecords;
    size_t skippedCorruptLines = 0;

    std::vector<BackupFileInfo> backups;
    int activeView = 0;     // 0=历史操作, 1=注册表备份
    int backupMode = 0;     // 0=概览与警告, 1=受影响键, 2=文件内容
    int dateRangeIndex = 0; // 0=全部, 1=24h, 2=7d, 3=30d, 4=90d
    std::wstring actionFilter;
    std::wstring statusFilter;
    std::wstring searchText;
    int selectedHistoryIdx = -1;
    int selectedBackupIdx = -1;
    int histSortCol = 0;
    bool histSortAsc = false;
    int bkpSortCol = 1;
    bool bkpSortAsc = false;

    std::vector<std::wstring> distinctActions;
    std::vector<std::wstring> distinctStatuses;

    int ActiveFilterCount() const {
        int n = 0;
        if (dateRangeIndex != 0) ++n;
        if (!actionFilter.empty()) ++n;
        if (!statusFilter.empty()) ++n;
        if (!searchText.empty()) ++n;
        return n;
    }

    static uint64_t ComputeFromUnix(int rangeIdx, uint64_t nowUnix) {
        uint64_t span = 0;
        switch (rangeIdx) {
            case 1: span = 86400ULL; break;
            case 2: span = 7ULL * 86400ULL; break;
            case 3: span = 30ULL * 86400ULL; break;
            case 4: span = 90ULL * 86400ULL; break;
            default: return 0;
        }
        if (nowUnix == 0) return 0;
        return nowUnix > span ? (nowUnix - span) : 1;
    }

    void RefreshFacets() {
        std::set<std::wstring> actions, statuses;
        for (const auto& r : allRecords) {
            if (!r.action.empty()) actions.insert(r.action);
            if (!r.status.empty()) statuses.insert(r.status);
        }
        distinctActions.assign(actions.begin(), actions.end());
        distinctStatuses.assign(statuses.begin(), statuses.end());
    }

    void SortFilteredRecords(int col, bool asc, bool keepSelection = false) {
        std::wstring keepId;
        if (keepSelection && selectedHistoryIdx >= 0 && selectedHistoryIdx < static_cast<int>(filteredRecords.size())) {
            keepId = filteredRecords[static_cast<size_t>(selectedHistoryIdx)].id;
        }
        histSortCol = col;
        histSortAsc = asc;
        auto cmpText = [](const std::wstring& a, const std::wstring& b) {
            return _wcsicmp(a.c_str(), b.c_str());
        };
        std::stable_sort(filteredRecords.begin(), filteredRecords.end(), [&](const HistoryRecord& a, const HistoryRecord& b) {
            int c = 0;
            switch (col) {
                case 0: c = (a.timestampUnix < b.timestampUnix) ? -1 : (a.timestampUnix > b.timestampUnix ? 1 : 0); break;
                case 1: c = cmpText(a.action, b.action); break;
                case 2: c = cmpText(a.target, b.target); break;
                case 3: c = cmpText(a.status, b.status); break;
                case 4: c = (a.itemCount < b.itemCount) ? -1 : (a.itemCount > b.itemCount ? 1 : 0); break;
                case 5: c = (a.bytesFreed < b.bytesFreed) ? -1 : (a.bytesFreed > b.bytesFreed ? 1 : 0); break;
                case 6: c = (a.bytesRecycled < b.bytesRecycled) ? -1 : (a.bytesRecycled > b.bytesRecycled ? 1 : 0); break;
                case 7: c = cmpText(util::GetFileName(a.backupFile), util::GetFileName(b.backupFile)); break;
                case 8: c = cmpText(a.id, b.id); break;
                default: c = 0; break;
            }
            return asc ? (c < 0) : (c > 0);
        });
        if (!keepId.empty()) {
            for (size_t i = 0; i < filteredRecords.size(); ++i) {
                if (filteredRecords[i].id == keepId) {
                    selectedHistoryIdx = static_cast<int>(i);
                    break;
                }
            }
        }
    }

    void SortBackups(int col, bool asc, bool keepSelection = false) {
        std::wstring keepPath;
        if (keepSelection && selectedBackupIdx >= 0 && selectedBackupIdx < static_cast<int>(backups.size())) {
            keepPath = backups[static_cast<size_t>(selectedBackupIdx)].filePath;
        }
        bkpSortCol = col;
        bkpSortAsc = asc;
        auto cmpText = [](const std::wstring& a, const std::wstring& b) {
            return _wcsicmp(a.c_str(), b.c_str());
        };
        std::stable_sort(backups.begin(), backups.end(), [&](const BackupFileInfo& a, const BackupFileInfo& b) {
            int c = 0;
            switch (col) {
                case 0: c = cmpText(a.fileName, b.fileName); break;
                case 1: c = (a.lastWriteUnix < b.lastWriteUnix) ? -1 : (a.lastWriteUnix > b.lastWriteUnix ? 1 : 0); break;
                case 2: c = (a.fileSizeBytes < b.fileSizeBytes) ? -1 : (a.fileSizeBytes > b.fileSizeBytes ? 1 : 0); break;
                case 3:
                    c = (a.keyCount < b.keyCount) ? -1 : (a.keyCount > b.keyCount ? 1 :
                        (a.valueCount < b.valueCount ? -1 : (a.valueCount > b.valueCount ? 1 : 0)));
                    break;
                case 4: c = cmpText(FormatBackupStatus(a), FormatBackupStatus(b)); break;
                case 5: c = cmpText(a.sha256Hex, b.sha256Hex); break;
                default: c = 0; break;
            }
            return asc ? (c < 0) : (c > 0);
        });
        if (!keepPath.empty()) {
            for (size_t i = 0; i < backups.size(); ++i) {
                if (util::EqualsI(backups[i].filePath, keepPath)) {
                    selectedBackupIdx = static_cast<int>(i);
                    break;
                }
            }
        }
    }

    void ApplyFilter(const OperationHistory& history, uint64_t nowUnix) {
        HistoryFilter f;
        f.searchText = searchText;
        f.actionFilter = actionFilter;
        f.statusFilter = statusFilter;
        f.fromUnix = ComputeFromUnix(dateRangeIndex, nowUnix);
        f.toUnix = 0;
        f.maxResults = 2000;
        filteredRecords = history.Filter(allRecords, f);
        SortFilteredRecords(histSortCol, histSortAsc, false);
        if (filteredRecords.empty()) {
            selectedHistoryIdx = -1;
        } else if (selectedHistoryIdx < 0 || selectedHistoryIdx >= static_cast<int>(filteredRecords.size())) {
            selectedHistoryIdx = 0;
        }
    }

    void ResetFilters() {
        dateRangeIndex = 0;
        actionFilter.clear();
        statusFilter.clear();
        searchText.clear();
    }

    std::wstring BuildHistorySummary() const {
        uint64_t freed = 0, recycled = 0;
        for (const auto& r : filteredRecords) {
            freed += r.bytesFreed;
            recycled += r.bytesRecycled;
        }
        std::wstring s = sysclean::i18n::Text(L"显示 ") + util::FormatCount(filteredRecords.size()) + L" / " +
                         util::FormatCount(allRecords.size()) + sysclean::i18n::Text(L" 条记录");
        if (const int active = ActiveFilterCount(); active > 0) {
            s += L" · " + std::wstring(sysclean::i18n::Text(L"已生效筛选: ")) + std::to_wstring(active);
        }
        if (freed > 0) s += sysclean::i18n::Text(L" · 累计释放 ") + util::FormatBytes(freed);
        if (recycled > 0) s += sysclean::i18n::Text(L" · 累计回收 ") + util::FormatBytes(recycled);
        if (skippedCorruptLines > 0) {
            s += sysclean::i18n::Text(L" · 警告: 已跳过 ") + util::FormatCount(skippedCorruptLines) + sysclean::i18n::Text(L" 条损坏日志行");
        }
        return s;
    }

    std::wstring BuildHistoryDetails(int idx) const {
        if (idx < 0 || idx >= static_cast<int>(filteredRecords.size())) {
            if (allRecords.empty()) return sysclean::i18n::Text(L"操作历史为空，尚无已记录的操作。");
            if (filteredRecords.empty()) return sysclean::i18n::Text(L"没有匹配当前筛选条件的操作记录，可点击“重置”清空筛选。");
            return sysclean::i18n::Text(L"请在上方列表中选择一条记录查看详情。");
        }
        const auto& record = filteredRecords[static_cast<size_t>(idx)];
        std::wstring details = OperationHistory::FormatDetails(record);
        if (IsCanceledStatus(record.status)) {
            if (record.itemCount > 0 || record.bytesFreed > 0 || record.bytesRecycled > 0) {
                details += L"\r\n" + std::wstring(sysclean::i18n::Text(L"已取消，但已处理 ")) +
                           util::FormatCount(static_cast<size_t>(record.itemCount)) +
                           sysclean::i18n::Text(L" 项（永久释放 ") + util::FormatBytes(record.bytesFreed) +
                           sysclean::i18n::Text(L"，移入回收站 ") + util::FormatBytes(record.bytesRecycled) +
                           sysclean::i18n::Text(L"）；取消不代表回滚。") + L"\r\n";
            } else {
                details += sysclean::i18n::Text(L"\r\n取消不代表回滚；上方数量和容量为已记录的处理结果。\r\n");
            }
        }
        if (util::EndsWithI(record.backupFile, L".reg"))
            details += sysclean::i18n::Text(L"注册表备份仅用于注册表恢复，不能恢复已删除的文件。\r\n");
        return details;
    }

    static std::wstring FormatBackupStatus(const BackupFileInfo& b) {
        if (!b.parseError.empty()) return sysclean::i18n::Text(L"解析失败");
        if (b.hasUnsafeDirectives) return sysclean::i18n::Text(L"含危险指令（禁止导入）");
        if (!b.isUtf16Le || !b.hasValidHeader) return sysclean::i18n::Text(L"格式异常（禁止导入）");
        if (b.trustedOrigin) return sysclean::i18n::Text(L"可信来源（摘要已匹配）");
        return sysclean::i18n::Text(L"未知来源（需二次确认）");
    }

    static bool CanImportBackup(const BackupFileInfo& b) {
        return b.parseError.empty() && b.isUtf16Le && b.hasValidHeader && !b.hasUnsafeDirectives && b.keyCount > 0;
    }

    static std::wstring BuildBackupOriginHint(const BackupFileInfo& b) {
        if (!b.parseError.empty()) return sysclean::i18n::Text(L"提示: 文件解析失败，无法导入。");
        if (b.hasUnsafeDirectives) return sysclean::i18n::Text(L"警告: 检测到删除/危险指令，SysClean 拒绝导入。");
        if (!b.isUtf16Le || !b.hasValidHeader) return sysclean::i18n::Text(L"警告: 不是有效的 UTF-16LE Windows 注册表文件。");
        if (!b.trustedOrigin) return sysclean::i18n::Text(L"额外警告: 来源未知，摘要未记录在历史中，导入将进行二次确认。");
        return sysclean::i18n::Text(L"状态: 已通过 SHA-256 历史摘要校验（导入前仍会生成回滚备份）。");
    }

    static std::wstring BuildBackupOverview(const BackupFileInfo& b) {
        std::wstring s;
        s += sysclean::i18n::Text(L"文件名: ") + b.fileName + L"\n";
        s += sysclean::i18n::Text(L"路径: ") + b.filePath + L"\n";
        s += sysclean::i18n::Text(L"大小: ") + util::FormatBytes(b.fileSizeBytes) + sysclean::i18n::Text(L"    修改时间: ") + FormatUnixLocal(b.lastWriteUnix) + L"\n";
        s += sysclean::i18n::Text(L"来源状态: ") + FormatBackupStatus(b) + L"\n";
        s += L"SHA-256: " + (b.sha256Hex.empty() ? sysclean::i18n::Text(L"未计算") : b.sha256Hex) + L"\n";
        s += sysclean::i18n::Text(L"编码: ") + std::wstring(b.isUtf16Le ? L"UTF-16 LE" : sysclean::i18n::Text(L"非 UTF-16 LE")) +
             sysclean::i18n::Text(L"    头部有效: ") + std::wstring(b.hasValidHeader ? sysclean::i18n::Text(L"是") : sysclean::i18n::Text(L"否")) +
             sysclean::i18n::Text(L"    键数: ") + util::FormatCount(b.keyCount) +
             sysclean::i18n::Text(L"    值数: ") + util::FormatCount(b.valueCount) + L"\n";
        if (!b.trustedOrigin) {
            s += sysclean::i18n::Text(L"\n[额外安全警告]\n该备份文件的 SHA-256 摘要未在 SysClean 操作历史中找到，可能为外部复制或手工修改的文件。\n");
            s += sysclean::i18n::Text(L"导入前必须完成两次明确确认，且系统会自动先生成新的回滚备份。\n");
        }
        if (b.hasUnsafeDirectives) {
            s += sysclean::i18n::Text(L"\n[阻断]\n检测到删除或危险指令（如 [-Key]、\"Value\"=-、@=-），安全策略禁止导入此文件。\n");
        }
        if (!b.parseError.empty()) {
            s += sysclean::i18n::Text(L"\n[解析错误]\n") + b.parseError + L"\n";
        }
        if (!b.warnings.empty()) {
            s += sysclean::i18n::Text(L"\n[检测警告]\n");
            for (const auto& w : b.warnings) s += L"• " + w + L"\n";
        }
        return s;
    }

    static std::wstring BuildBackupKeysText(const BackupFileInfo& b) {
        if (b.affectedKeys.empty()) return sysclean::i18n::Text(L"未解析到受影响的注册表键。");
        std::wstring s = sysclean::i18n::Text(L"共涉及 ") + util::FormatCount(b.affectedKeys.size()) + sysclean::i18n::Text(L" 个注册表键：\n");
        size_t limit = std::min(b.affectedKeys.size(), kMaxDisplayedKeys);
        for (size_t i = 0; i < limit; ++i) {
            s += std::to_wstring(i + 1) + L". " + b.affectedKeys[i] + L"\n";
        }
        if (b.affectedKeys.size() > limit) {
            s += sysclean::i18n::Text(L"... 另有 ") + util::FormatCount(b.affectedKeys.size() - limit) + sysclean::i18n::Text(L" 个键未展开显示。\n");
        }
        return s;
    }

    static std::wstring BuildBackupRawText(const BackupFileInfo& b) {
        if (b.previewText.empty()) return sysclean::i18n::Text(L"（无可用文件内容预览，请点击“检查”重新读取）");
        return b.previewText;
    }

    std::wstring BuildBackupDetailText() const {
        if (selectedBackupIdx < 0 || selectedBackupIdx >= static_cast<int>(backups.size())) {
            return backups.empty() ? sysclean::i18n::Text(L"未发现可管理的 .reg 注册表备份文件。") : sysclean::i18n::Text(L"请在上方列表中选择一个备份文件。");
        }
        const auto& b = backups[static_cast<size_t>(selectedBackupIdx)];
        if (backupMode == 1) return BuildBackupKeysText(b);
        if (backupMode == 2) return BuildBackupRawText(b);
        return BuildBackupOverview(b);
    }

    static std::wstring BuildImportResultText(const BackupImportResult& r, const std::wstring& fileName) {
        std::wstring s;
        if (r.cancelled) {
            s = sysclean::i18n::Text(L"已取消导入备份: ") + fileName + sysclean::i18n::Text(L"\n未对注册表做任何修改。\n");
        } else if (r.succeeded) {
            s = sysclean::i18n::Text(L"导入成功: ") + fileName + L"\n";
            s += sysclean::i18n::Text(L"处理键数: ") + util::FormatCount(r.keysProcessed) +
                 sysclean::i18n::Text(L"    应用值数: ") + util::FormatCount(r.valuesApplied) +
                 sysclean::i18n::Text(L"    跳过值数: ") + util::FormatCount(r.valuesSkipped) + L"\n";
            s += sysclean::i18n::Text(L"回滚备份文件: ") + (r.rollbackBackupFile.empty() ? sysclean::i18n::Text(L"（未返回路径）") : r.rollbackBackupFile) + L"\n";
        } else {
            s = sysclean::i18n::Text(L"导入失败: ") + fileName + L"\n";
            if (!r.error.empty()) s += sysclean::i18n::Text(L"错误原因: ") + r.error + L"\n";
            if (!r.rollbackBackupFile.empty()) s += sysclean::i18n::Text(L"回滚备份文件: ") + r.rollbackBackupFile + L"\n";
        }
        if (!r.notes.empty()) {
            s += sysclean::i18n::Text(L"\n备注:\n");
            for (const auto& n : r.notes) s += L"• " + n + L"\n";
        }
        return s;
    }

    void PopulateSmokeData(uint64_t nowUnix) {
        allRecords.clear();
        skippedCorruptLines = 0;

        HistoryRecord r1;
        r1.timestampUnix = nowUnix > 1800 ? nowUnix - 1800 : 1;
        r1.timestampLocal = FormatUnixLocal(r1.timestampUnix);
        r1.id = L"smoke-1";
        r1.action = L"系统清理";
        r1.target = L"临时文件与缓存（演示）";
        r1.status = L"成功";
        r1.itemCount = 42;
        r1.bytesFreed = 256ULL * 1024 * 1024;
        r1.detail = sysclean::i18n::Text(L"冒烟测试内存数据，未读取真实磁盘。");
        allRecords.push_back(r1);

        HistoryRecord r2;
        r2.timestampUnix = nowUnix > 5 * 86400 ? nowUnix - 5 * 86400 : 1;
        r2.timestampLocal = FormatUnixLocal(r2.timestampUnix);
        r2.id = L"smoke-2";
        r2.action = L"注册表修复";
        r2.target = L"无效右键菜单残留（演示）";
        r2.status = L"部分成功";
        r2.itemCount = 3;
        r2.bytesRecycled = 12ULL * 1024 * 1024;
        r2.backupFile = L"demo_trusted.reg";
        r2.backupSha256 = std::wstring(64, L'a');
        r2.detail = sysclean::i18n::Text(L"已生成演示回滚备份。");
        allRecords.push_back(r2);

        backups.clear();
        BackupFileInfo b1;
        b1.filePath = L"C:\\Demo\\demo_trusted.reg";
        b1.fileName = L"demo_trusted.reg";
        b1.fileSizeBytes = 2048;
        b1.lastWriteUnix = r2.timestampUnix;
        b1.sha256Hex = std::wstring(64, L'a');
        b1.isUtf16Le = true;
        b1.hasValidHeader = true;
        b1.trustedOrigin = true;
        b1.keyCount = 2;
        b1.valueCount = 4;
        b1.affectedKeys = {L"HKEY_CURRENT_USER\\Software\\SysCleanSmoke\\A", L"HKEY_CURRENT_USER\\Software\\SysCleanSmoke\\B"};
        b1.previewText = L"Windows Registry Editor Version 5.00\n\n[HKEY_CURRENT_USER\\Software\\SysCleanSmoke\\A]\n\"Demo\"=\"Ok\"\n";
        backups.push_back(b1);

        BackupFileInfo b2;
        b2.filePath = L"C:\\Demo\\external_unknown.reg";
        b2.fileName = L"external_unknown.reg";
        b2.fileSizeBytes = 1024;
        b2.lastWriteUnix = nowUnix > 10 * 86400 ? nowUnix - 10 * 86400 : 1;
        b2.sha256Hex = std::wstring(64, L'b');
        b2.isUtf16Le = true;
        b2.hasValidHeader = true;
        b2.trustedOrigin = false;
        b2.keyCount = 1;
        b2.valueCount = 1;
        b2.affectedKeys = {L"HKEY_CURRENT_USER\\Software\\SysCleanSmoke\\External"};
        b2.warnings = {sysclean::i18n::Text(L"未在历史记录中找到此文件 SHA-256 摘要")};
        b2.previewText = L"Windows Registry Editor Version 5.00\n\n[HKEY_CURRENT_USER\\Software\\SysCleanSmoke\\External]\n\"Flag\"=dword:00000001\n";
        backups.push_back(b2);

        RefreshFacets();
        selectedBackupIdx = backups.empty() ? -1 : 0;
    }
};

