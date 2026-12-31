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

#include "ui/history_page/view_model.inc"

class HistoryWindow final : public ToolWindow {
#include "ui/history_page/window_ui.inc"
#include "ui/history_page/actions.inc"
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
