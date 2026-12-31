#include "ui/i18n.hpp"
#include "ui/tool_window.hpp"
#include "engine/history.hpp"
#include "engine/win_utils.hpp"

#include <shellapi.h>
#include <shobjidl.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace sysclean::ui {

namespace {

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

class HistoryWindow final : public ToolWindow {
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
};

} // namespace

void ShowHistory(HWND parent, bool dark, bool smoke) {
    static std::atomic<bool> sOpen{false};
    bool expected = false;
    if (!sOpen.compare_exchange_strong(expected, true)) return;
    struct Guard {
        std::atomic<bool>& flag;
        ~Guard() { flag.store(false); }
    } guard{sOpen};
    HistoryWindow wnd(smoke);
    wnd.show(parent, dark, sysclean::i18n::Text(L"SysClean — 操作历史与注册表备份"), 896, 528, smoke);
}
std::unique_ptr<ToolWindow> MakeHistory(bool smoke) { return std::make_unique<HistoryWindow>(smoke); }

bool TestHistoryUI(std::string& error) {
    struct LangGuard {
        sysclean::i18n::Language prev;
        LangGuard() : prev(sysclean::i18n::CurrentLanguage()) {
            sysclean::i18n::SetForTest(sysclean::i18n::Language::Chinese);
        }
        ~LangGuard() { sysclean::i18n::SetForTest(prev); }
    } langGuard;
    auto fail = [&](const char* msg) { error = msg; return false; };

    const uint64_t now = 1700000000ULL;
    OperationHistory dummyHist(L"C:\\NonExistent_SysClean_TestHistoryUI");
    HistoryViewModel vm;

    // 1. Smoke data isolation + facets + filtering
    vm.PopulateSmokeData(now);
    if (vm.allRecords.size() != 2 || vm.backups.size() != 2) return fail("PopulateSmokeData count mismatch");
    if (vm.distinctActions.size() != 2 || vm.distinctStatuses.size() != 2) return fail("RefreshFacets mismatch");

    vm.ApplyFilter(dummyHist, now);
    if (vm.filteredRecords.size() != 2 || vm.selectedHistoryIdx != 0) return fail("Default filter failed");

    vm.dateRangeIndex = 1; // 24h
    vm.ApplyFilter(dummyHist, now);
    if (vm.filteredRecords.size() != 1 || vm.filteredRecords[0].id != L"smoke-1") return fail("24h date filter failed");

    vm.dateRangeIndex = 2; // 7d
    vm.ApplyFilter(dummyHist, now);
    if (vm.filteredRecords.size() != 2) return fail("7d date filter failed");

    vm.actionFilter = L"注册表修复";
    vm.statusFilter = L"部分成功";
    vm.ApplyFilter(dummyHist, now);
    if (vm.filteredRecords.size() != 1 || vm.filteredRecords[0].id != L"smoke-2") return fail("Action/status filter failed");

    vm.searchText = L"no_such_keyword";
    vm.ApplyFilter(dummyHist, now);
    if (!vm.filteredRecords.empty() || vm.selectedHistoryIdx != -1) return fail("Empty selection clamp failed");

    vm.ResetFilters();
    vm.searchText = L"临时文件";
    vm.ApplyFilter(dummyHist, now);
    if (vm.filteredRecords.size() != 1 || vm.filteredRecords[0].id != L"smoke-1") return fail("Search filter failed");

    vm.skippedCorruptLines = 3;
    std::wstring summary = vm.BuildHistorySummary();
    if (summary.find(L"3") == std::wstring::npos || summary.find(L"损坏") == std::wstring::npos) {
        return fail("Summary corrupt line warning missing");
    }

    // 2. Backup status, origin warnings, import gating, rollback formatting
    BackupFileInfo trusted = vm.backups[0];
    BackupFileInfo unknown = vm.backups[1];
    BackupFileInfo unsafe = trusted;
    unsafe.hasUnsafeDirectives = true;
    BackupFileInfo badFmt = trusted;
    badFmt.isUtf16Le = false;
    BackupFileInfo parseErr = trusted;
    parseErr.parseError = L"语法错误";

    if (!HistoryViewModel::CanImportBackup(trusted)) return fail("Trusted backup should be importable");
    if (!HistoryViewModel::CanImportBackup(unknown)) return fail("Unknown origin backup should remain importable with double confirm");
    if (HistoryViewModel::CanImportBackup(unsafe)) return fail("Unsafe backup must not be importable");
    if (HistoryViewModel::CanImportBackup(badFmt)) return fail("Bad encoding backup must not be importable");
    if (HistoryViewModel::CanImportBackup(parseErr)) return fail("Parse error backup must not be importable");

    if (HistoryViewModel::BuildBackupOverview(unknown).find(L"二次确认") == std::wstring::npos) {
        return fail("Unknown origin extra warning missing");
    }
    if (HistoryViewModel::BuildBackupKeysText(trusted).find(L"SysCleanSmoke\\A") == std::wstring::npos) {
        return fail("Affected keys text missing");
    }

    BackupImportResult res;
    res.succeeded = true;
    res.keysProcessed = 2;
    res.valuesApplied = 4;
    res.rollbackBackupFile = L"C:\\Demo\\rollback_001.reg";
    std::wstring resText = HistoryViewModel::BuildImportResultText(res, L"demo_trusted.reg");
    if (resText.find(L"rollback_001.reg") == std::wstring::npos) return fail("Rollback backup path missing in result text");

    // 3. Helper checks
    if (NormalizeCsvPath(L"C:\\Temp\\out") != L"C:\\Temp\\out.csv") return fail("NormalizeCsvPath suffix failed");
    if (NormalizeCsvPath(L"C:\\Temp\\out.CSV") != L"C:\\Temp\\out.CSV") return fail("NormalizeCsvPath preserve failed");
    if (HistoryViewModel::ComputeFromUnix(0, now) != 0) return fail("ComputeFromUnix(0) failed");
    if (HistoryViewModel::ComputeFromUnix(4, now) != now - 90ULL * 86400ULL) return fail("ComputeFromUnix(90d) failed");

    return true;
}

} // namespace sysclean::ui
