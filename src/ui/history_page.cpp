#include "ui/i18n.hpp"
#include "ui/tool_window.hpp"
#include "engine/history.hpp"
#include "engine/win_utils.hpp"

#include <shellapi.h>
#include <shobjidl.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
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
    ID_BKP_RESULT_HINT,

    ID_STATUS
};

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

    std::vector<std::wstring> distinctActions;
    std::vector<std::wstring> distinctStatuses;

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

    void ApplyFilter(const OperationHistory& history, uint64_t nowUnix) {
        HistoryFilter f;
        f.searchText = searchText;
        f.actionFilter = actionFilter;
        f.statusFilter = statusFilter;
        f.fromUnix = ComputeFromUnix(dateRangeIndex, nowUnix);
        f.toUnix = 0;
        f.maxResults = 2000;
        filteredRecords = history.Filter(allRecords, f);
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
        if (freed > 0) s += sysclean::i18n::Text(L" · 累计释放 ") + util::FormatBytes(freed);
        if (recycled > 0) s += sysclean::i18n::Text(L" · 累计回收 ") + util::FormatBytes(recycled);
        if (skippedCorruptLines > 0) {
            s += sysclean::i18n::Text(L" · 警告: 已跳过 ") + util::FormatCount(skippedCorruptLines) + sysclean::i18n::Text(L" 条损坏日志行");
        }
        return s;
    }

    std::wstring BuildHistoryDetails(int idx) const {
        if (idx < 0 || idx >= static_cast<int>(filteredRecords.size())) {
            return filteredRecords.empty() ? sysclean::i18n::Text(L"暂无符合筛选条件的操作记录。") : sysclean::i18n::Text(L"请在上方列表中选择一条记录查看详情。");
        }
        return OperationHistory::FormatDetails(filteredRecords[static_cast<size_t>(idx)]);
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
    explicit HistoryWindow(bool smokeMode)
        : smoke_(smokeMode) {
        if (!smoke_) {
            historyDir_ = OperationHistory::DefaultHistoryDirectory();
            backupDir_ = BackupManager().BackupDirectory();
        }
    }

    ~HistoryWindow() override {
        if (darkEditBg_) DeleteObject(darkEditBg_);
    }

    void init() override {
        if (dark) darkEditBg_ = CreateSolidBrush(RGB(29, 35, 45));

        // Top navigation bar
        button(ID_TAB_HISTORY, sysclean::i18n::Text(L"▸ 历史操作记录"), 16, 12, 170, 32);
        button(ID_TAB_BACKUPS, sysclean::i18n::Text(L"注册表备份与恢复"), 194, 12, 186, 32);
        label(ID_LBL_DIR, smoke_ ? sysclean::i18n::Text(L"冒烟模式：仅演示内存数据，不访问或修改真实用户数据") : (sysclean::i18n::Text(L"历史目录: ") + historyDir_),
              394, 19, 546, 20);

        // View 0: History filters + list + details + actions
        label(ID_HIST_DATE_LBL, sysclean::i18n::Text(L"时间:"), 16, 58, 38, 22);
        add(ID_HIST_DATE, WC_COMBOBOXW, L"", 54, 54, 118, 180, WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL);
        for (const wchar_t* s : {sysclean::i18n::Text(L"全部时间"), sysclean::i18n::Text(L"近 24 小时"), sysclean::i18n::Text(L"近 7 天"), sysclean::i18n::Text(L"近 30 天"), sysclean::i18n::Text(L"近 90 天")}) {
            SendMessageW(ctl(ID_HIST_DATE), CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(s));
        }
        SendMessageW(ctl(ID_HIST_DATE), CB_SETCURSEL, 0, 0);

        label(ID_HIST_ACTION_LBL, sysclean::i18n::Text(L"类型:"), 180, 58, 38, 22);
        add(ID_HIST_ACTION, WC_COMBOBOXW, L"", 218, 54, 142, 220, WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL);
        label(ID_HIST_STATUS_LBL, sysclean::i18n::Text(L"状态:"), 368, 58, 38, 22);
        add(ID_HIST_STATUS, WC_COMBOBOXW, L"", 406, 54, 112, 180, WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL);
        label(ID_HIST_SEARCH_LBL, sysclean::i18n::Text(L"搜索:"), 526, 58, 38, 22);
        edit(ID_HIST_SEARCH, L"", 564, 54, 206, 26);
        button(ID_HIST_RESET, sysclean::i18n::Text(L"重置"), 778, 53, 72, 28);
        button(ID_HIST_REFRESH, sysclean::i18n::Text(L"刷新"), 858, 53, 82, 28);

        label(ID_HIST_SUMMARY, sysclean::i18n::Text(L"就绪"), 16, 88, 924, 20);
        list(ID_HIST_LIST, 16, 112, 924, 250, {
            {sysclean::i18n::Text(L"时间"), 146}, {sysclean::i18n::Text(L"操作类型"), 128}, {sysclean::i18n::Text(L"目标对象"), 276},
            {sysclean::i18n::Text(L"状态"), 88}, {sysclean::i18n::Text(L"数量"), 62}, {sysclean::i18n::Text(L"释放/回收"), 104}, {sysclean::i18n::Text(L"备份"), 92}
        });
        label(ID_HIST_DET_LBL, sysclean::i18n::Text(L"操作详情"), 16, 368, 200, 20);
        add(ID_HIST_DETAIL, L"EDIT", L"", 16, 390, 924, 144,
            WS_TABSTOP | WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL);

        button(ID_HIST_EXPORT, sysclean::i18n::Text(L"导出 CSV..."), 16, 544, 136, 32);
        button(ID_HIST_RECYCLE, sysclean::i18n::Text(L"打开回收站"), 162, 544, 120, 32);
        button(ID_HIST_CLEAR, sysclean::i18n::Text(L"清除历史记录"), 796, 544, 144, 32);

        // View 1: Registry backups + inspection + import/delete
        label(ID_BKP_SUMMARY, sysclean::i18n::Text(L"就绪"), 16, 58, 636, 22);
        button(ID_BKP_OPENDIR, sysclean::i18n::Text(L"打开备份目录"), 660, 53, 116, 30);
        button(ID_BKP_INSPECT, sysclean::i18n::Text(L"检查"), 784, 53, 76, 30);
        button(ID_BKP_REFRESH, sysclean::i18n::Text(L"刷新"), 868, 53, 72, 30);

        list(ID_BKP_LIST, 16, 90, 924, 228, {
            {sysclean::i18n::Text(L"备份文件名"), 270}, {sysclean::i18n::Text(L"修改时间"), 146}, {sysclean::i18n::Text(L"大小"), 82},
            {sysclean::i18n::Text(L"键/值数"), 82}, {sysclean::i18n::Text(L"来源与安全状态"), 194}, {sysclean::i18n::Text(L"SHA-256 前缀"), 126}
        });
        button(ID_BKP_MODE_INFO, sysclean::i18n::Text(L"▸ 概览与警告"), 16, 326, 108, 26);
        button(ID_BKP_MODE_KEYS, sysclean::i18n::Text(L"受影响键"), 130, 326, 108, 26);
        button(ID_BKP_MODE_RAW, sysclean::i18n::Text(L"文件内容"), 244, 326, 108, 26);
        label(ID_BKP_ORIGIN_HINT, L"", 364, 330, 576, 20);
        add(ID_BKP_DETAIL, L"EDIT", L"", 16, 358, 924, 176,
            WS_TABSTOP | WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL);

        button(ID_BKP_IMPORT, sysclean::i18n::Text(L"安全导入备份..."), 16, 544, 170, 32);
        button(ID_BKP_DELETE, sysclean::i18n::Text(L"删除备份"), 196, 544, 116, 32);
        label(ID_BKP_RESULT_HINT, L"", 328, 550, 612, 20);

        label(ID_STATUS, sysclean::i18n::Text(L"就绪"), 16, 586, 924, 22);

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
            default: break;
        }
    }

    void notify(NMHDR* nm) override {
        if (!nm || updating_ || nm->code != LVN_ITEMCHANGED) return;
        auto* lv = reinterpret_cast<NMLISTVIEW*>(nm);
        if (!(lv->uChanged & LVIF_STATE) || !(lv->uNewState & LVIS_SELECTED) || (lv->uOldState & LVIS_SELECTED)) return;
        if (nm->idFrom == ID_HIST_LIST) {
            vm_.selectedHistoryIdx = lv->iItem;
            set(ID_HIST_DETAIL, ToCrLf(vm_.BuildHistoryDetails(lv->iItem)));
        } else if (nm->idFrom == ID_BKP_LIST) {
            vm_.selectedBackupIdx = lv->iItem;
            RenderBackupDetails();
        }
    }

    void onAsyncFailed() override {
        SetActionsEnabled(true);
        set(ID_STATUS, sysclean::i18n::Text(L"后台操作失败，请检查文件和可用资源。"));
    }

    bool message(UINT msg, WPARAM wp, LPARAM lp, LRESULT& res) override {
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
        if (dark && darkEditBg_ && (msg == WM_CTLCOLOREDIT || msg == WM_CTLCOLORLISTBOX || msg == WM_CTLCOLORSTATIC)) {
            HDC hdc = reinterpret_cast<HDC>(wp);
            SetTextColor(hdc, RGB(232, 237, 245));
            SetBkColor(hdc, RGB(29, 35, 45));
            if (msg == WM_CTLCOLORSTATIC) {
                HWND target = reinterpret_cast<HWND>(lp);
                int cid = target ? GetDlgCtrlID(target) : 0;
                if (cid != ID_HIST_DETAIL && cid != ID_BKP_DETAIL) return false;
            }
            res = reinterpret_cast<LRESULT>(darkEditBg_);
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
    HistoryViewModel vm_;
    HBRUSH darkEditBg_ = nullptr;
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
        UpdateBackupActionState();
    }

    void UpdateBackupActionState() {
        bool canAct = !busy() && vm_.selectedBackupIdx >= 0 &&
                      vm_.selectedBackupIdx < static_cast<int>(vm_.backups.size());
        bool canImport = canAct && HistoryViewModel::CanImportBackup(vm_.backups[static_cast<size_t>(vm_.selectedBackupIdx)]);
        if (HWND h = ctl(ID_BKP_IMPORT)) EnableWindow(h, canImport ? TRUE : FALSE);
        if (HWND h = ctl(ID_BKP_DELETE)) EnableWindow(h, canAct ? TRUE : FALSE);
        if (HWND h = ctl(ID_BKP_INSPECT)) EnableWindow(h, canAct ? TRUE : FALSE);
    }

    void SwitchView(int viewIdx) {
        vm_.activeView = viewIdx;
        set(ID_TAB_HISTORY, viewIdx == 0 ? sysclean::i18n::Text(L"▸ 历史操作记录") : sysclean::i18n::Text(L"历史操作记录"));
        set(ID_TAB_BACKUPS, viewIdx == 1 ? sysclean::i18n::Text(L"▸ 注册表备份与恢复") : sysclean::i18n::Text(L"注册表备份与恢复"));
        if (!smoke_) {
            set(ID_LBL_DIR, viewIdx == 0 ? (sysclean::i18n::Text(L"历史目录: ") + historyDir_) : (sysclean::i18n::Text(L"备份目录: ") + backupDir_));
        }
        SetGroupVisible({
            ID_HIST_DATE_LBL, ID_HIST_DATE, ID_HIST_ACTION_LBL, ID_HIST_ACTION,
            ID_HIST_STATUS_LBL, ID_HIST_STATUS, ID_HIST_SEARCH_LBL, ID_HIST_SEARCH,
            ID_HIST_RESET, ID_HIST_REFRESH, ID_HIST_SUMMARY, ID_HIST_LIST,
            ID_HIST_DET_LBL, ID_HIST_DETAIL, ID_HIST_EXPORT, ID_HIST_RECYCLE, ID_HIST_CLEAR
        }, viewIdx == 0);
        SetGroupVisible({
            ID_BKP_SUMMARY, ID_BKP_OPENDIR, ID_BKP_INSPECT, ID_BKP_REFRESH, ID_BKP_LIST,
            ID_BKP_MODE_INFO, ID_BKP_MODE_KEYS, ID_BKP_MODE_RAW, ID_BKP_ORIGIN_HINT,
            ID_BKP_DETAIL, ID_BKP_IMPORT, ID_BKP_DELETE, ID_BKP_RESULT_HINT
        }, viewIdx == 1);
    }

    void SetBackupMode(int mode) {
        vm_.backupMode = mode;
        set(ID_BKP_MODE_INFO, mode == 0 ? sysclean::i18n::Text(L"▸ 概览与警告") : sysclean::i18n::Text(L"概览与警告"));
        set(ID_BKP_MODE_KEYS, mode == 1 ? sysclean::i18n::Text(L"▸ 受影响键") : sysclean::i18n::Text(L"受影响键"));
        set(ID_BKP_MODE_RAW, mode == 2 ? sysclean::i18n::Text(L"▸ 文件内容") : sysclean::i18n::Text(L"文件内容"));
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
        updating_ = true;
        clear(ID_HIST_LIST);
        for (const auto& r : vm_.filteredRecords) {
            uint64_t space = r.bytesFreed + r.bytesRecycled;
            row(ID_HIST_LIST, {
                r.timestampLocal.empty() ? FormatUnixLocal(r.timestampUnix) : r.timestampLocal,
                sysclean::i18n::Display(r.action), r.target, sysclean::i18n::Display(r.status), util::FormatCount(static_cast<size_t>(r.itemCount)),
                space > 0 ? util::FormatBytes(space) : L"-",
                r.backupFile.empty() ? sysclean::i18n::Text(L"无") : util::GetFileName(r.backupFile)
            });
        }
        if (vm_.selectedHistoryIdx >= 0 && vm_.selectedHistoryIdx < static_cast<int>(vm_.filteredRecords.size())) {
            ListView_SetItemState(ctl(ID_HIST_LIST), vm_.selectedHistoryIdx, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        }
        updating_ = false;
        set(ID_HIST_SUMMARY, vm_.BuildHistorySummary());
        set(ID_HIST_DETAIL, ToCrLf(vm_.BuildHistoryDetails(vm_.selectedHistoryIdx)));
    }

    void RenderBackups() {
        updating_ = true;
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
            ListView_SetItemState(ctl(ID_BKP_LIST), vm_.selectedBackupIdx, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        }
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
        if (!confirm(sysclean::i18n::Text(L"确定要清除所有 SysClean 月度历史记录文件吗？\n\n注意：此操作仅清除历史日志，不会删除任何已清理的文件或注册表备份文件。"))) return;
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
    wnd.show(parent, dark, sysclean::i18n::Text(L"SysClean — 操作历史与注册表备份"), 980, 680, smoke);
}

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
