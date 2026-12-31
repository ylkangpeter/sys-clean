#include "ui/i18n.hpp"
#include "engine/visual.hpp"
#include "engine/win_utils.hpp"
#include "ui/theme.hpp"
#include "ui/tool_window.hpp"

#include <d2d1.h>
#include <dwrite.h>
#include <shellapi.h>
#include <windowsx.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <memory>
#include <string>
#include <vector>
namespace sysclean::ui {
using util::FormatBytes; using util::FormatCount; using util::GetParentDir;
using util::IsDirectoryRaw; using util::PathExistsRaw; using util::Trim; using util::WideToUtf8;
namespace {

#include "ui/visual_page/dialog_controls.inc"

class VisualDialog final : public ToolWindow {
#include "ui/visual_page/dialog_views.inc"
#include "ui/visual_page/render_canvas.inc"
};

} // namespace

void ShowVisual(HWND parent, bool dark, bool smoke, const std::wstring& root, bool growth, const std::wstring& baselinePath) {
    VisualDialog dlg(root, growth, smoke, baselinePath); dlg.show(parent, dark, sysclean::i18n::Text(L"空间可视化与异常增长"), 1180, 740, smoke);
}
bool TestVisualUI(std::string& error) {
    struct LangGuard {
        sysclean::i18n::Language prev;
        LangGuard() : prev(sysclean::i18n::CurrentLanguage()) {
            sysclean::i18n::SetForTest(sysclean::i18n::Language::Chinese);
        }
        ~LangGuard() { sysclean::i18n::SetForTest(prev); }
    } langGuard;
    auto fail = [&](const std::string& m) { error = m; return false; };
    if (EmptySnapshotHint(L"C:\\Demo").find(L"快照") == std::wstring::npos) return fail("EmptySnapshotHint missing Chinese snapshot guidance.");
    GrowthThresholds thr{}; std::wstring ew;
    if (ParseThresholds(L"-5", L"256", L"50", true, thr, ew) || ParseThresholds(L"abc", L"256", L"50", true, thr, ew)) return fail("Invalid threshold should fail.");
    if (!ParseThresholds(L"512", L"128", L"25.5", false, thr, ew) || thr.absoluteBytes != 512ULL * kVisualMiB || thr.relativeMinBytes != 128ULL * kVisualMiB || thr.includeAddedAsRelative) return fail("Threshold parse mismatch.");
    auto ds = BuildSyntheticDataset(L"D:\\Workspace");
    auto trend = BuildTrendFromMetadata(ds.metas, ds.root);
    if (!trend.valid || trend.points.size() != 4) return fail("Synthetic trend must have 4 points.");
    for (size_t i = 1; i < trend.points.size(); ++i) if (trend.points[i].timestampUnix < trend.points[i - 1].timestampUnix) return fail("Trend points not ascending.");
    auto sP = SelectBaselineSnapshot(ds.metas, ds.root, BaselineMode::Prior, ds.newSnap.timestampUnix);
    auto s7 = SelectBaselineSnapshot(ds.metas, ds.root, BaselineMode::Days7, ds.newSnap.timestampUnix);
    auto s30 = SelectBaselineSnapshot(ds.metas, ds.root, BaselineMode::Days30, ds.newSnap.timestampUnix);
    auto sC = SelectBaselineSnapshot(ds.metas, ds.root, BaselineMode::Custom, ds.newSnap.timestampUnix, 0, ds.metas[0].filePath);
    if (!sP.found || !s7.found || !s30.found || !sC.found || s7.baselineDateText.empty() || s7.currentDateText.empty()) return fail("Baseline modes/dates failed.");
    auto rep = AnalyzeGrowth(ds.oldSnap, ds.newSnap, GrowthThresholds{});
    if (!rep.valid || rep.growthHotspots.empty() || rep.shrinkHotspots.empty() || rep.attributionTotals.empty()) return fail("AnalyzeGrowth report incomplete.");
    bool sawAdd = false, sawRem = false;
    for (const auto& h : rep.growthHotspots) if (h.isNew || h.status == DiffStatus::Added) sawAdd = true;
    for (const auto& h : rep.shrinkHotspots) if (h.status == DiffStatus::Removed) sawRem = true;
    if (!sawAdd || !sawRem || ResolveJumpDiffNode(rep.diff, rep.growthHotspots.front()) >= rep.diff.nodes.size()) return fail("Added/Removed or jump target failed.");
    SubtreeFileStats st = ComputeSubtreeFileStats(ds.newSnap, 0, 100);
    if (st.topLargeFiles.empty() || st.topLargeFiles.size() > 100 || !st.hasUnknownSmallBucket) return fail("SubtreeFileStats invalid.");
    for (size_t i = 1; i < st.topLargeFiles.size(); ++i) { const VisualLargeFile& a = st.topLargeFiles[i - 1]; const VisualLargeFile& b = st.topLargeFiles[i]; if (a.bytes < b.bytes) return fail("VisualLargeFile not sorted desc."); }
    uint64_t tSum = 0; for (const auto& ts : st.typeStats) tSum += ts.bytes;
    if (tSum != st.totalBytes) return fail("typeStats sum must equal totalBytes.");
    TreemapOptions opts{640.0f, 400.0f, 48, 120.0f};
    TreemapLayout tmS = BuildTreemapLayout(ds.newSnap, 0, opts), tmD = BuildTreemapLayout(rep.diff, 0, opts);
    if (tmS.items.empty() || tmD.items.empty()) return fail("Treemap layouts empty.");
    const auto& f = tmS.items.front();
    if (tmS.HitTest(f.rect.x + f.rect.w * 0.5f, f.rect.y + f.rect.h * 0.5f) < 0) return fail("Treemap HitTest failed.");
    if (FormatSignedSize(1024).find(L"+") == std::wstring::npos || FormatSignedSize(-1024).find(L"-") == std::wstring::npos || FormatSignedSize(0) != L"0 B") return fail("Signed size format mismatch.");
    return true;
}

} // namespace sysclean::ui
