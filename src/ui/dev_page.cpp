#include "ui/i18n.hpp"
#include "ui/pages.hpp"
#include "engine/development.hpp"
#include "engine/history.hpp"
#include "engine/win_utils.hpp"
#include "ui/tool_window.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cwchar>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace sysclean {
namespace {

#include "ui/dev_page/view_model.inc"

} // namespace

namespace ui {
namespace {

#include "ui/dev_page/window.inc"

} // namespace

void ShowDevelopment(HWND parent, bool dark, bool smoke) {
    DevPageWindow win(smoke);
    win.show(parent, dark, sysclean::i18n::Text(L"SysClean — 开发环境与缓存清理"), 960, 620, smoke);
}
std::unique_ptr<ToolWindow> MakeDevelopment(bool smoke) { return std::make_unique<DevPageWindow>(smoke); }

} // namespace ui

bool ui::TestDevUI(std::string& error) {
    struct LangGuard {
        sysclean::i18n::Language prev;
        LangGuard() : prev(sysclean::i18n::CurrentLanguage()) {
            sysclean::i18n::SetForTest(sysclean::i18n::Language::Chinese);
        }
        ~LangGuard() { sysclean::i18n::SetForTest(prev); }
    } langGuard;
    auto fail = [&](const char* m) { error = m; return false; };
    std::wstring reason;
    DevTarget dep; dep.kind = DevItemKind::ProjectDependencies; dep.canClean = true; dep.path = L"C:\\w\\node_modules";
    if (!IsPreviewOnlyTarget(dep) || IsSelectableForClean(dep) || SetItemSelection(dep, true, reason) || dep.selected || reason.empty())
        return fail("ProjectDependencies must be enforced preview-only with reason");

    for (auto k : {DevItemKind::LocalRepositoryReport, DevItemKind::DockerReclaimable, DevItemKind::ModelData}) {
        DevTarget t; t.kind = k; t.canClean = true;
        if (SetItemSelection(t, true, reason) || t.selected) return fail("Report/Docker/Model must be preview-only");
    }
    DevTarget blocked; blocked.kind = DevItemKind::CacheDirectory; blocked.canClean = true;
    blocked.blockedByPolicy = true; blocked.blockedReason = sysclean::i18n::Text(L"受保护");
    if (SetItemSelection(blocked, true, reason) || blocked.selected || reason.empty()) return fail("Policy-blocked must reject");
    DevTarget cleaned; cleaned.kind = DevItemKind::CacheDirectory; cleaned.canClean = true; cleaned.cleaned = true;
    if (SetItemSelection(cleaned, true, reason) || cleaned.selected) return fail("Cleaned item must reject");

    DevTarget winC; winC.scope = DevScope::Windows; winC.kind = DevItemKind::CacheDirectory; winC.canClean = true; winC.sizeBytes = 1024;
    DevTarget wslC; wslC.scope = DevScope::Wsl; wslC.distro = L"Ubuntu"; wslC.kind = DevItemKind::CacheDirectory; wslC.canClean = true; wslC.sizeBytes = 2048;
    DevToolGroup g; g.title = L"npm"; g.items = {winC, dep, blocked, wslC};
    auto gst = SetGroupSelection(g, true);
    if (gst.changed != 2 || gst.skipped != 2 || !g.items[0].selected || g.items[1].selected || g.items[2].selected || !g.items[3].selected)
        return fail("SetGroupSelection invariant mismatch");

    DevScanResult scan; scan.groups.push_back(g);
    if (BuildDevDisplayRows(scan, kFilterAll).size() != 1) return fail("Collapsed group must emit 1 row");
    scan.groups[0].expanded = true;
    if (BuildDevDisplayRows(scan, kFilterAll).size() != 5) return fail("Expanded group must emit 5 rows");
    auto prevRows = BuildDevDisplayRows(scan, kFilterPreviewOnly);
    auto wslRows = BuildDevDisplayRows(scan, kFilterWsl);
    if (prevRows.size() != 2 || prevRows[1].itemIdx != 1 || wslRows.size() != 2 || wslRows[1].itemIdx != 3)
        return fail("Filter rows mismatch");

    auto csWsl = BuildCleanConfirmMessage(scan);
    if (!csWsl.hasWsl || csWsl.winCount != 1 || csWsl.wslCount != 1 ||
        csWsl.message.find(L"不可逆") == std::wstring::npos || csWsl.message.find(L"Ubuntu") == std::wstring::npos)
        return fail("WSL confirm must warn irreversible with distro");
    scan.groups[0].items[3].selected = false;
    auto csWin = BuildCleanConfirmMessage(scan);
    if (csWin.hasWsl || csWin.message.find(L"不可逆") != std::wstring::npos)
        return fail("Windows-only confirm must not warn WSL");

    if (ClampOldLogDays(5) != kDevOldLogDays || ClampOldLogDays(90) != 90) return fail("ClampOldLogDays floor");
    if (FormatAgeText(0, 100000) != L"未知" || FormatAgeText(100000, 103600) != L"今日" ||
        FormatAgeText(100000, 100000 + 40ULL * 86400ULL) != L"40 天前") return fail("FormatAgeText mismatch");

    DevCleanResult cres;
    cres.items.push_back({L"1", L"npm", DevScope::Wsl, L"Ubuntu", L"/tmp/x", DevCleanStatus::Failed, 0, L"denied"});
    cres.items.push_back({L"2", L"npm", DevScope::Windows, L"", L"C:\\ok", DevCleanStatus::Recycled, 100, L""});
    auto es = FormatCleanErrorsSummary(cres);
    if (es.find(L"/tmp/x") == std::wstring::npos || es.find(L"C:\\ok") != std::wstring::npos)
        return fail("FormatCleanErrorsSummary mismatch");
    return true;
}

} // namespace sysclean
