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

enum ControlId : int {
    kIdTabTreemap = 1001, kIdTabGrowth, kIdRootLabel, kIdRefresh, kIdOpenDir, kIdStatus,
    kIdUp = 1010, kIdRootBtn, kIdToggleDiff, kIdMapInfo, kIdTypesHdr, kIdTypesList, kIdLargeHdr, kIdLargeList,
    kIdBaseLbl = 1020, kIdBaseMode, kIdCustomSnap, kIdJumpTreemap,
    kIdThrAbsLbl, kIdThrAbs, kIdThrRelLbl, kIdThrRelMin, kIdThrPctLbl, kIdThrRelPct,
    kIdThrAdded, kIdApplyThr, kIdFilter, kIdGrowthSummary, kIdAttrHdr, kIdAttrList, kIdHotspotList,
    kIdDetailTypes = 1045, kIdDetailLarge, kIdClearSource, kIdAdvancedThresholds, kIdThresholdSummary,
    kIdCanvas = 1050
};

constexpr const wchar_t* kCanvasClass = L"SysCleanVisualCanvas";
constexpr float kBreadcrumbH = 28.0f, kLegendH = 44.0f;

template <typename T> void SafeRelease(T*& p) { if (p) { p->Release(); p = nullptr; } }

void RightAlignCols(HWND lv, std::initializer_list<int> cols) {
    if (!lv) return;
    for (int col : cols) {
        LVCOLUMNW lvc{};
        lvc.mask = LVCF_FMT;
        if (ListView_GetColumn(lv, col, &lvc)) {
            lvc.fmt = (lvc.fmt & ~LVCFMT_JUSTIFYMASK) | LVCFMT_RIGHT;
            ListView_SetColumn(lv, col, &lvc);
        }
    }
}

std::wstring FormatPercent(double r) {
    wchar_t b[32]{}; swprintf(b, 32, L"%.1f%%", std::clamp(r, 0.0, 1.0) * 100.0); return b;
}
std::wstring FormatGrowthPct(double pct, bool isNew, DiffStatus st) {
    if (isNew || st == DiffStatus::Added) return sysclean::i18n::Text(L"新增");
    if (st == DiffStatus::Removed) return sysclean::i18n::Text(L"移除");
    wchar_t b[32]{}; swprintf(b, 32, L"%.1f%%", pct); return b;
}
std::wstring FormatSignedSize(int64_t d) { return d == 0 ? L"0 B" : FormatSignedBytes(d); }
std::wstring FormatDurationBrief(uint64_t sec) {
    if (sec < 3600) return std::to_wstring(sec / 60) + sysclean::i18n::Text(L" 分钟");
    if (sec < 86400 * 2) return std::to_wstring(sec / 3600) + sysclean::i18n::Text(L" 小时");
    wchar_t b[48]{}; swprintf(b, 48, sysclean::i18n::Text(L"%.1f 天"), static_cast<double>(sec) / 86400.0); return b;
}
const wchar_t* DiffStatusLabel(DiffStatus st) {
    static constexpr const wchar_t* k[] = {L"未变", L"增长", L"缩减", L"新增", L"移除"};
    size_t i = static_cast<size_t>(st); return sysclean::i18n::Text(i < 5 ? k[i] : L"未变");
}
const wchar_t* BaselineModeLabel(BaselineMode m) {
    static constexpr const wchar_t* k[] = {L"上一份", L"近 7 天", L"近 30 天", L"自定义"};
    size_t i = static_cast<size_t>(m); return sysclean::i18n::Text(i < 4 ? k[i] : L"上一份");
}

bool ParseNonNegDouble(const std::wstring& s, double& out) {
    std::wstring t = Trim(s); if (t.empty()) return false;
    wchar_t* end = nullptr; double v = wcstod(t.c_str(), &end);
    if (end == t.c_str() || *end != L'\0' || !std::isfinite(v) || v < 0.0) return false;
    out = v; return true;
}

bool ParseThresholds(const std::wstring& absS, const std::wstring& relS, const std::wstring& pctS,
                     bool incAdded, GrowthThresholds& out, std::wstring& err) {
    double a = 0, r = 0, p = 0;
    if (!ParseNonNegDouble(absS, a) || a > 1048576.0) { err = sysclean::i18n::Text(L"绝对阈值请输入 0～1048576 的 MiB 数值。"); return false; }
    if (!ParseNonNegDouble(relS, r) || r > 1048576.0) { err = sysclean::i18n::Text(L"相对最小阈值请输入 0～1048576 的 MiB 数值。"); return false; }
    if (!ParseNonNegDouble(pctS, p) || p > 10000.0) { err = sysclean::i18n::Text(L"相对比例请输入 0～10000 的百分比。"); return false; }
    out = GrowthThresholds{};
    out.absoluteBytes = static_cast<uint64_t>(a * static_cast<double>(kVisualMiB));
    out.relativeMinBytes = static_cast<uint64_t>(r * static_cast<double>(kVisualMiB));
    out.relativePercent = p;
    out.includeAddedAsRelative = incAdded;
    return true;
}

std::wstring EmptySnapshotHint(const std::wstring& root) {
    return sysclean::i18n::Text(L"未找到「") + (root.empty() ? sysclean::i18n::Text(L"目标目录") : root) + sysclean::i18n::Text(L"」的历史快照。\r\n"
           L"请先回到主窗口「空间快照」页面，选择该目录并点击“创建快照”，\r\n"
           L"完成后重新打开本窗口或点击右上角“刷新快照”。（本窗口不会自动扫描磁盘）");
}

uint32_t ResolveJumpDiffNode(const DiffTree& diff, const GrowthHotspot& hs) {
    if (diff.nodes.empty() || hs.diffNodeIdx == kInvalidNode || hs.diffNodeIdx >= diff.nodes.size()) return 0;
    const auto& n = diff.nodes[hs.diffNodeIdx];
    if (n.isFile || n.isSmallFilesAggregate) {
        return (n.parentIdx != kInvalidNode && n.parentIdx < diff.nodes.size()) ? n.parentIdx : 0;
    }
    return hs.diffNodeIdx;
}

std::wstring NodeLabelForSnap(const SpaceSnapshot& snap, uint32_t idx) {
    if (idx == 0) return snap.rootPath.empty() ? sysclean::i18n::Text(L"根目录") : snap.rootPath;
    auto n = snap.NodeNameWide(idx); return n.empty() ? sysclean::i18n::Text(L"(未命名)") : n;
}
std::wstring NodeLabelForDiff(const DiffTree& diff, uint32_t idx) {
    if (idx == 0) return diff.rootPath.empty() ? sysclean::i18n::Text(L"根目录") : diff.rootPath;
    return (idx < diff.nodes.size() && !diff.nodes[idx].name.empty()) ? diff.nodes[idx].name : sysclean::i18n::Text(L"(未命名)");
}

struct BreadcrumbSeg { uint32_t nodeIdx = 0; std::wstring label; D2D1_RECT_F rect{}; };

struct SnapBuilder {
    SpaceSnapshot snap;
    uint32_t Add(uint32_t parent, const std::wstring& name, bool isFile,
                 uint64_t bytes = 0, uint32_t files = 0, uint64_t smallB = 0, uint32_t smallC = 0) {
        std::string u8 = WideToUtf8(name);
        SnapNode n{};
        n.nameOffset = static_cast<uint32_t>(snap.stringPool.size());
        n.nameLen = static_cast<uint32_t>(u8.size());
        snap.stringPool.append(u8);
        n.parentIdx = parent; n.flags = isFile ? 1u : 0u;
        n.totalBytes = bytes; n.totalFiles = files; n.smallFilesBytes = smallB; n.smallFilesCount = smallC;
        uint32_t idx = static_cast<uint32_t>(snap.nodes.size());
        snap.nodes.push_back(n);
        if (parent != kInvalidNode && parent < snap.nodes.size()) {
            uint32_t& head = snap.nodes[parent].firstChildIdx;
            if (head == kInvalidNode) head = idx;
            else { uint32_t c = head; while (snap.nodes[c].nextSiblingIdx != kInvalidNode) c = snap.nodes[c].nextSiblingIdx; snap.nodes[c].nextSiblingIdx = idx; }
        }
        return idx;
    }
    void Rollup(uint32_t idx = 0) {
        SnapNode& n = snap.nodes[idx];
        if (n.IsFile()) { if (!n.totalFiles) n.totalFiles = 1; return; }
        uint64_t sb = n.smallFilesBytes; uint32_t sf = n.smallFilesCount;
        for (uint32_t c = n.firstChildIdx; c != kInvalidNode; c = snap.nodes[c].nextSiblingIdx) {
            Rollup(c); sb += snap.nodes[c].totalBytes; sf += snap.nodes[c].totalFiles;
        }
        n.totalBytes = sb; n.totalFiles = sf;
    }
};

struct SyntheticDataset {
    std::wstring root;
    std::vector<SnapshotMeta> metas;
    std::vector<SpaceSnapshot> snaps;
    SpaceSnapshot oldSnap, newSnap;
};

SyntheticDataset BuildSyntheticDataset(const std::wstring& rootInput) {
    SyntheticDataset ds;
    ds.root = rootInput.empty() ? L"D:\\Workspace" : NormalizeSnapshotRootPath(rootInput);
    constexpr uint64_t kNow = 1798340000ULL, kDay = 86400ULL;
    const std::pair<uint64_t, const wchar_t*> defs[4] = {
        {kNow - 30 * kDay, L"synthetic://snap-30d.csnp"}, {kNow - 7 * kDay, L"synthetic://snap-7d.csnp"},
        {kNow - 1 * kDay, L"synthetic://snap-1d.csnp"}, {kNow, L"synthetic://snap-now.csnp"}
    };
    for (int st = 0; st < 4; ++st) {
        SnapBuilder b;
        b.snap.rootPath = ds.root; b.snap.filePath = defs[st].second;
        b.snap.timestampUnix = defs[st].first; b.snap.largeFileThresholdBytes = 8ULL * kVisualMiB;
        uint32_t rt = b.Add(kInvalidNode, ds.root, false, 0, 0, 180ULL * kVisualMiB, 340);
        uint32_t dD = b.Add(rt, L"Docker", false, 0, 0, 48ULL * kVisualMiB, 22);
        b.Add(dD, L"wsl-data.vhdx", true, (st == 0 ? 10ULL : (st == 1 ? 12ULL : (st == 2 ? 15ULL : 18ULL))) * kVisualGiB, 1);
        uint32_t dDl = b.Add(rt, L"Downloads", false, 0, 0, 35ULL * kVisualMiB, 18);
        b.Add(dDl, L"movie-4k.mp4", true, 3ULL * kVisualGiB, 1);
        if (st >= 2) b.Add(dDl, L"ubuntu-24.04.iso", true, 2200ULL * kVisualMiB, 1);
        if (st <= 1) b.Add(dDl, L"old-installer.exe", true, 640ULL * kVisualMiB, 1);
        uint32_t dP = b.Add(rt, L"Projects", false, 0, 0, 120ULL * kVisualMiB, 150);
        b.Add(dP, L"archive-backup.zip", true, 1600ULL * kVisualMiB, 1);
        b.Add(dP, L"engine.db", true, 900ULL * kVisualMiB, 1);
        b.Add(dP, L"main.cpp", true, 12ULL * kVisualMiB, 1);
        uint32_t dL = b.Add(rt, L"Logs", false, 0, 0, 16ULL * kVisualMiB, 12);
        b.Add(dL, L"server.log", true, (st == 3 ? 260ULL : (st == 2 ? 950ULL : 1700ULL)) * kVisualMiB, 1);
        b.Rollup(rt);
        SnapshotMeta m{b.snap.filePath, ds.root, b.snap.timestampUnix, b.snap.nodes[0].totalBytes, b.snap.nodes[0].totalFiles, 0};
        ds.metas.push_back(std::move(m));
        ds.snaps.push_back(std::move(b.snap));
    }
    ds.oldSnap = ds.snaps[1]; ds.newSnap = ds.snaps[3];
    return ds;
}

D2D1_COLOR_F CategoryColor(VisualFileCategory c, bool dark) {
    static constexpr uint32_t kD[] = {0x64748B,0x38BDF8,0x2DD4BF,0xF472B6,0xFBBF24,0x60A5FA,0x34D399,0xFB923C,0xA78BFA,0x818CF8,0x94A3B8,0xE879F9};
    static constexpr uint32_t kL[] = {0x94A3B8,0x0284C7,0x0D9488,0xDB2777,0xD97706,0x2563EB,0x059669,0xEA580C,0x7C3AED,0x4F46E5,0x64748B,0xA21CAF};
    size_t i = static_cast<size_t>(c); return Hex((dark ? kD : kL)[i < 12 ? i : 0]).ToD2D();
}
D2D1_COLOR_F TreemapItemFill(const TreemapItem& it, bool diffMode, bool dark) {
    if (diffMode) {
        static constexpr uint32_t kD[] = {0x334155, 0xDC2626, 0x059669, 0xD97706, 0x475569};
        static constexpr uint32_t kL[] = {0x94A3B8, 0xEF4444, 0x10B981, 0xF59E0B, 0x64748B};
        size_t i = static_cast<size_t>(it.diffStatus); return Hex((dark ? kD : kL)[i < 5 ? i : 0], 0.82f).ToD2D();
    }
    if (it.kind == VisualItemKind::Directory) return Hex(dark ? 0x2563EB : 0x3B82F6, 0.80f).ToD2D();
    if (it.kind == VisualItemKind::SmallFilesGroup || it.kind == VisualItemKind::OtherGroup) return Hex(dark ? 0x475569 : 0x64748B, 0.80f).ToD2D();
    return CategoryColor(it.fileCategory, dark);
}

class VisualDialog final : public ToolWindow {
public:
    VisualDialog(const std::wstring& root, bool initialGrowth, bool smokeMode, const std::wstring& baselinePath)
        : root_(root.empty() ? L"" : NormalizeSnapshotRootPath(root)), initialBaselinePath_(baselinePath), growthView_(initialGrowth), smoke_(smokeMode) { if (!baselinePath.empty()) baselineMode_ = BaselineMode::Custom; }
    ~VisualDialog() override { ReleaseD2D(); }

    void init() override {
        pal_ = dark ? MakeDarkPalette() : MakeLightPalette(); EnsureCanvasClass();
        button(kIdTabTreemap, sysclean::i18n::Text(L"矩形图"), 12, 10, 96, 30); button(kIdTabGrowth, sysclean::i18n::Text(L"异常增长"), 114, 10, 96, 30);
        label(kIdRootLabel, sysclean::i18n::Text(L"根目录：") + (root_.empty() ? sysclean::i18n::Text(L"（未指定）") : root_), 224, 15, 680, 22);
        button(kIdRefresh, sysclean::i18n::Text(L"刷新快照"), 928, 10, 98, 30); button(kIdOpenDir, sysclean::i18n::Text(L"打开所在目录"), 1034, 10, 118, 30);
        label(kIdStatus, sysclean::i18n::Text(L"正在初始化..."), 14, 46, 1138, 22);
        button(kIdUp, sysclean::i18n::Text(L"上一级"), 12, 74, 74, 28); button(kIdRootBtn, sysclean::i18n::Text(L"根目录"), 92, 74, 74, 28); button(kIdToggleDiff, sysclean::i18n::Text(L"差异视图"), 172, 74, 88, 28);
        label(kIdMapInfo, sysclean::i18n::Text(L"悬停查看详情，单击选中，双击目录可下钻。"), 268, 79, 440, 22);
        button(kIdDetailTypes, sysclean::i18n::Text(L"类型分布"), 730, 74, 110, 28); button(kIdDetailLarge, sysclean::i18n::Text(L"Top 100 大文件"), 846, 74, 150, 28);
        label(kIdTypesHdr, sysclean::i18n::Text(L"文件类型分布（含未知/小文件）"), 730, 104, 420, 22);
        list(kIdTypesList, 730, 104, 422, 220, {{sysclean::i18n::Text(L"类型"), 132}, {sysclean::i18n::Text(L"大小"), 92}, {sysclean::i18n::Text(L"占比"), 64}, {sysclean::i18n::Text(L"文件数"), 86}}, false, true, 0);
        RightAlignCols(ctl(kIdTypesList), {1, 2, 3});
        label(kIdLargeHdr, sysclean::i18n::Text(L"Top 100 大文件"), 730, 332, 420, 22);
        list(kIdLargeList, 730, 356, 422, 330, {{sysclean::i18n::Text(L"名称"), 116}, {sysclean::i18n::Text(L"类型"), 56}, {sysclean::i18n::Text(L"大小"), 72}, {sysclean::i18n::Text(L"占比"), 52}, {sysclean::i18n::Text(L"路径"), 126}}, false, true, 4);
        RightAlignCols(ctl(kIdLargeList), {2, 3});
        label(kIdBaseLbl, sysclean::i18n::Text(L"对比基线："), 12, 79, 70, 22);
        HWND cbMode = add(kIdBaseMode, L"COMBOBOX", L"", 84, 75, 108, 180, WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL);
        for (int i = 0; i < 4; ++i) SendMessageW(cbMode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(BaselineModeLabel(static_cast<BaselineMode>(i))));
        SendMessageW(cbMode, CB_SETCURSEL, static_cast<WPARAM>(baselineMode_), 0);
        add(kIdCustomSnap, L"COMBOBOX", L"", 200, 75, 300, 220, WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL);
        button(kIdJumpTreemap, sysclean::i18n::Text(L"跳转矩形图"), 512, 74, 108, 28);
        button(kIdAdvancedThresholds, sysclean::i18n::Text(L"高级阈值"), 12, 109, 138, 28);
        label(kIdThresholdSummary, L"", 300, 110, 450, 24);
        label(kIdThrAbsLbl, sysclean::i18n::Text(L"绝对(MiB)"), 12, 113, 66, 22); edit(kIdThrAbs, L"1024", 80, 110, 68, 25);
        label(kIdThrRelLbl, sysclean::i18n::Text(L"相对最小(MiB)"), 158, 113, 92, 22); edit(kIdThrRelMin, L"256", 252, 110, 66, 25);
        label(kIdThrPctLbl, sysclean::i18n::Text(L"相对(%)"), 328, 113, 52, 22); edit(kIdThrRelPct, L"50", 382, 110, 52, 25);
        SendMessageW(add(kIdThrAdded, L"BUTTON", sysclean::i18n::Text(L"新增按相对阈值"), 446, 111, 134, 24, WS_TABSTOP | BS_AUTOCHECKBOX), BM_SETCHECK, BST_CHECKED, 0);
        button(kIdApplyThr, sysclean::i18n::Text(L"应用阈值"), 588, 109, 86, 26);
        HWND cbFilt = add(kIdFilter, L"COMBOBOX", L"", 684, 109, 128, 160, WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL);
        for (const wchar_t* s : {sysclean::i18n::Text(L"全部异动"), sysclean::i18n::Text(L"增长热点"), sysclean::i18n::Text(L"缩减热点"), sysclean::i18n::Text(L"仅新增/移除")}) SendMessageW(cbFilt, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(s));
        SendMessageW(cbFilt, CB_SETCURSEL, 0, 0);
        label(kIdGrowthSummary, L"", 12, 142, 1140, 22); label(kIdAttrHdr, sysclean::i18n::Text(L"归因来源汇总（净变化带符号）"), 730, 168, 422, 22);
        button(kIdClearSource, sysclean::i18n::Text(L"清除来源筛选"), 1000, 164, 150, 26);
        list(kIdAttrList, 730, 198, 422, 172, {{sysclean::i18n::Text(L"来源"), 96}, {sysclean::i18n::Text(L"净变化"), 76}, {sysclean::i18n::Text(L"增长"), 70}, {sysclean::i18n::Text(L"缩减"), 70}, {sysclean::i18n::Text(L"项数"), 48}}, false, true, 0);
        RightAlignCols(ctl(kIdAttrList), {1, 2, 3, 4});
        list(kIdHotspotList, 12, 380, 1140, 306, {{sysclean::i18n::Text(L"状态"), 58}, {sysclean::i18n::Text(L"来源"), 118}, {sysclean::i18n::Text(L"变化"), 104}, {sysclean::i18n::Text(L"当前大小"), 96}, {sysclean::i18n::Text(L"原大小"), 96}, {sysclean::i18n::Text(L"幅度"), 68}, {sysclean::i18n::Text(L"路径"), 260}}, false, true, 6);
        RightAlignCols(ctl(kIdHotspotList), {2, 3, 4, 5});
        canvasHwnd_ = CreateWindowExW(0, kCanvasClass, L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS, 0, 0, 100, 100, hwnd,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdCanvas)), GetModuleHandleW(nullptr), this);
        initialized_ = true; LayoutControls(); ApplyViewVisibility();
        if (smoke_) LoadSmokeData(); else StartLoadSnapshots();
    }

    void command(int id, int code) override {
        if (id == kIdTabTreemap) { SwitchView(false); return; }
        if (id == kIdTabGrowth) { SwitchView(true); return; }
        if (id == kIdAdvancedThresholds) { thresholdsExpanded_ = !thresholdsExpanded_; ApplyViewVisibility(); return; }
        if (id == kIdClearSource) { ClearAttributionFilter(true); return; }
        if (id == kIdDetailTypes || id == kIdDetailLarge) { detailLarge_ = id == kIdDetailLarge; ApplyViewVisibility(); return; }
        if (id == kIdRefresh) { if (smoke_) set(kIdStatus, sysclean::i18n::Text(L"冒烟模式使用合成数据，跳过磁盘刷新。")); else StartLoadSnapshots(); return; }
        if (id == kIdOpenDir) { OpenPathInExplorer(selectedPath_); return; }
        if (id == kIdUp) { DrillUp(); return; }
        if (id == kIdRootBtn) { DrillTo(0); return; }
        if (id == kIdToggleDiff && growthReport_.valid) {
            treemapDiffMode_ = !treemapDiffMode_; selectedItemIdx_ = hoveredItemIdx_ = -1;
            if (treemapDiffMode_) diffNodeIdx_ = 0; else snapNodeIdx_ = 0;
            UpdateTreemapControls(); StartRelayoutTreemap(); return;
        }
        if (id == kIdJumpTreemap) { JumpSelectedHotspotToTreemap(); return; }
        if (id == kIdApplyThr) { ApplyThresholdsAndAnalyze(); return; }
        if (id == kIdBaseMode && code == CBN_SELCHANGE) {
            baselineMode_ = static_cast<BaselineMode>(std::clamp(static_cast<int>(SendMessageW(ctl(kIdBaseMode), CB_GETCURSEL, 0, 0)), 0, 3));
            ApplyThresholdsAndAnalyze(); return;
        }
        if (id == kIdCustomSnap && code == CBN_SELCHANGE) {
            if (baselineMode_ != BaselineMode::Custom) { baselineMode_ = BaselineMode::Custom; SendMessageW(ctl(kIdBaseMode), CB_SETCURSEL, 3, 0); }
            ApplyThresholdsAndAnalyze(); return;
        }
        if (id == kIdFilter && code == CBN_SELCHANGE) {
            hotspotFilter_ = static_cast<int>(SendMessageW(ctl(kIdFilter), CB_GETCURSEL, 0, 0));
            ClearAttributionFilter(true);
        }
    }

    void notify(NMHDR* nm) override {
        if (!nm) return;
        if (nm->code == LVN_ITEMCHANGED) {
            auto* lvn = reinterpret_cast<NMLISTVIEW*>(nm);
            if ((lvn->uOldState & LVIS_SELECTED) && !(lvn->uNewState & LVIS_SELECTED) &&
                (nm->idFrom == kIdHotspotList || nm->idFrom == kIdLargeList)) {
                selectedPath_.clear();
                UpdateActionButtons();
            }
            if (!(lvn->uNewState & LVIS_SELECTED) || lvn->iItem < 0) return;
            if (nm->idFrom == kIdAttrList && static_cast<size_t>(lvn->iItem) < growthReport_.attributionTotals.size()) {
                if (clearingAttrSelection_) return;
                attributionFilter_ = growthReport_.attributionTotals[lvn->iItem].label; set(kIdAttrHdr, sysclean::i18n::Text(L"来源: ") + attributionFilter_); PopulateHotspotList();
            } else if (nm->idFrom == kIdLargeList && static_cast<size_t>(lvn->iItem) < stats_.topLargeFiles.size()) {
                selectedPath_ = stats_.topLargeFiles[lvn->iItem].fullPath; UpdateActionButtons();
            } else if (nm->idFrom == kIdHotspotList && static_cast<size_t>(lvn->iItem) < displayedHotspots_.size()) {
                selectedPath_ = displayedHotspots_[lvn->iItem].fullPath; UpdateActionButtons();
            }
        } else if (nm->code == NM_DBLCLK) {
            if (nm->idFrom == kIdHotspotList) JumpSelectedHotspotToTreemap();
            else if (nm->idFrom == kIdLargeList) {
                int s = selected(kIdLargeList);
                if (s >= 0 && static_cast<size_t>(s) < stats_.topLargeFiles.size()) OpenPathInExplorer(stats_.topLargeFiles[s].fullPath);
            }
        }
    }

    bool layoutControls() override {
        if (initialized_) {
            LayoutControls();
            return true;
        }
        return false;
    }

    bool message(UINT msg, WPARAM, LPARAM lp, LRESULT& res) override {
        if (msg == WM_GETMINMAXINFO) {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
            mmi->ptMinTrackSize.x = px(900); mmi->ptMinTrackSize.y = px(560); res = 0; return true;
        }
        return false;
    }

private:
    static void EnsureCanvasClass() {
        static ATOM atom = 0; if (atom) return;
        WNDCLASSEXW wc{}; wc.cbSize=sizeof(wc); wc.style = CS_DBLCLKS; wc.lpfnWndProc = CanvasProc;
        wc.hInstance = GetModuleHandleW(nullptr); wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.lpszClassName = kCanvasClass; atom = RegisterClassExW(&wc);
    }

    static LRESULT CALLBACK CanvasProc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
        auto* self = (m == WM_NCCREATE)
            ? static_cast<VisualDialog*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams)
            : reinterpret_cast<VisualDialog*>(GetWindowLongPtrW(h, GWLP_USERDATA));
        if (m == WM_NCCREATE) SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        if (!self) return DefWindowProcW(h, m, wp, lp);
        if (m == WM_PAINT) { PAINTSTRUCT ps{}; BeginPaint(h, &ps); self->PaintCanvas(); EndPaint(h, &ps); return 0; }
        if (m == WM_ERASEBKGND) return 1;
        if (m == WM_SIZE && self->rt_) {
            RECT rc{}; GetClientRect(h, &rc);
            self->rt_->Resize(D2D1::SizeU(std::max(1L, rc.right - rc.left), std::max(1L, rc.bottom - rc.top)));
            InvalidateRect(h, nullptr, FALSE);
            if (self->initialized_ && !self->growthView_ && !self->draggingSplitter_ && self->hasCurrentSnap_) self->StartRelayoutTreemap();
            return 0;
        }
        if (m == WM_MOUSEMOVE && self->draggingSplitter_) {
            POINT pt{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)}; ClientToScreen(h, &pt); ScreenToClient(self->hwnd, &pt);
            RECT parent{}; GetClientRect(self->hwnd, &parent);
            int width = MulDiv(parent.right - parent.left, 96, self->dpi) - 24;
            if (width >= 1080) { int left = std::clamp(MulDiv(pt.x, 96, self->dpi) - 12, 300, width - 370); self->splitRatio_ = static_cast<float>(left) / static_cast<float>(width); self->LayoutControls(); }
            SetCursor(LoadCursorW(nullptr, IDC_SIZEWE)); return 0;
        }
        if (m == WM_LBUTTONUP && self->draggingSplitter_) {
            self->draggingSplitter_ = false; ReleaseCapture(); self->StartRelayoutTreemap(); return 0;
        }
        if (m == WM_CAPTURECHANGED && self->draggingSplitter_) { self->draggingSplitter_ = false; self->StartRelayoutTreemap(); return 0; }
        if (m == WM_MOUSEMOVE) {
            RECT canvas{}; GetClientRect(h, &canvas); RECT parent{}; GetClientRect(self->hwnd, &parent);
            if (!self->growthView_ && MulDiv(parent.right - parent.left, 96, self->dpi) - 24 >= 1080 && GET_X_LPARAM(lp) >= canvas.right - self->px(10)) { SetCursor(LoadCursorW(nullptr, IDC_SIZEWE)); return 0; }
            if (!self->trackingLeave_) { TRACKMOUSEEVENT tme{sizeof(tme), TME_LEAVE, h, 0}; TrackMouseEvent(&tme); self->trackingLeave_ = true; }
            self->OnCanvasMove(GET_X_LPARAM(lp) * 96.0f / static_cast<float>(self->dpi), GET_Y_LPARAM(lp) * 96.0f / static_cast<float>(self->dpi));
            return 0;
        }
        if (m == WM_MOUSELEAVE) {
            self->trackingLeave_ = false; self->hoveredItemIdx_ = self->hoveredCrumbIdx_ = self->hoveredTrendIdx_ = -1;
            InvalidateRect(h, nullptr, FALSE); return 0;
        }
        if (m == WM_LBUTTONDOWN || m == WM_LBUTTONDBLCLK) {
            RECT canvas{}; GetClientRect(h, &canvas); RECT parent{}; GetClientRect(self->hwnd, &parent);
            if (m == WM_LBUTTONDOWN && !self->growthView_ && MulDiv(parent.right - parent.left, 96, self->dpi) - 24 >= 1080 && GET_X_LPARAM(lp) >= canvas.right - self->px(10)) { self->draggingSplitter_ = true; SetCapture(h); return 0; }
            self->OnCanvasClick(GET_X_LPARAM(lp) * 96.0f / static_cast<float>(self->dpi),
                                GET_Y_LPARAM(lp) * 96.0f / static_cast<float>(self->dpi), m == WM_LBUTTONDBLCLK);
            return 0;
        }
        return DefWindowProcW(h, m, wp, lp);
    }

    void MoveCtl(int id, int x, int y, int w, int h) { if (HWND c = ctl(id)) MoveWindow(c, px(x), px(y), px(std::max(1, w)), px(std::max(1, h)), TRUE); }
    void LayoutControls() {
        RECT rc{}; GetClientRect(hwnd, &rc);
        int W = MulDiv(rc.right - rc.left, 96, dpi), H = MulDiv(rc.bottom - rc.top, 96, dpi);
        int pad = 12, innerW = std::max(400, W - pad * 2);
        MoveCtl(kIdTabTreemap, pad, 10, 96, 30); MoveCtl(kIdTabGrowth, pad + 102, 10, 96, 30);
        MoveCtl(kIdOpenDir, W - pad - 118, 10, 118, 30); MoveCtl(kIdRefresh, W - pad - 224, 10, 98, 30);
        MoveCtl(kIdRootLabel, pad + 212, 15, innerW - 446, 22); MoveCtl(kIdStatus, pad, 46, innerW, 20);
        int rightW = std::clamp(innerW * 36 / 100, 320, 460), leftW = innerW - rightW - 10, rightX = pad + leftW + 10;
        if (!growthView_) {
            MoveCtl(kIdUp, pad, 74, 74, 28); MoveCtl(kIdRootBtn, pad + 80, 74, 74, 28);
            MoveCtl(kIdToggleDiff, pad + 160, 74, 88, 28);
            const bool stacked = innerW < 1080;
            int mapW = stacked ? innerW : std::clamp(static_cast<int>(innerW * splitRatio_), 300, innerW - 370);
            int panelX = stacked ? pad : pad + mapW + 10, panelW = stacked ? innerW : innerW - mapW - 10;
            MoveCtl(kIdMapInfo, pad + 256, 79, std::max(1, mapW - 256), 22);
            int mapH = stacked ? std::max(120, (H - 160) / 2) : std::max(120, H - 120);
            int panelY = stacked ? 116 + mapH : 74;
            if (canvasHwnd_) MoveWindow(canvasHwnd_, px(pad), px(108), px(mapW), px(mapH), TRUE);
            MoveCtl(kIdDetailTypes, panelX, panelY, 110, 28); MoveCtl(kIdDetailLarge, panelX + 116, panelY, 150, 28);
            MoveCtl(kIdTypesHdr, panelX, panelY + 34, panelW, 22); MoveCtl(kIdLargeHdr, panelX, panelY + 34, panelW, 22);
            int listY = panelY + 58, listH = std::max(80, H - 12 - listY);
            MoveCtl(kIdTypesList, panelX, listY, panelW, listH); MoveCtl(kIdLargeList, panelX, listY, panelW, listH);
        } else {
            int cbW = std::min(380, std::max(160, innerW - 320));
            MoveCtl(kIdBaseLbl, pad, 79, 70, 22); MoveCtl(kIdBaseMode, pad + 72, 75, 108, 180);
            MoveCtl(kIdCustomSnap, pad + 188, 75, cbW, 220); MoveCtl(kIdJumpTreemap, pad + 196 + cbW, 74, 110, 28);
            MoveCtl(kIdAdvancedThresholds, pad, 109, 138, 28); MoveCtl(kIdFilter, pad + 146, 109, 128, 160); MoveCtl(kIdThresholdSummary, pad + 284, 111, std::max(100, innerW - 284), 22);
            int extra = thresholdsExpanded_ ? 36 : 0;
            MoveCtl(kIdThrAbsLbl, pad, 149, 66, 22); MoveCtl(kIdThrAbs, pad + 68, 146, 68, 25);
            MoveCtl(kIdThrRelLbl, pad + 146, 149, 92, 22); MoveCtl(kIdThrRelMin, pad + 240, 146, 66, 25);
            MoveCtl(kIdThrPctLbl, pad + 316, 149, 52, 22); MoveCtl(kIdThrRelPct, pad + 370, 146, 52, 25);
            MoveCtl(kIdThrAdded, pad + 434, 147, 134, 24); MoveCtl(kIdApplyThr, pad + 576, 145, 86, 26);
            MoveCtl(kIdGrowthSummary, pad, 142 + extra, innerW, 22);
            int chartY = 168 + extra;
            int upperH = std::clamp((H - chartY - 22) * 42 / 100, 140, 240), listY = chartY + upperH + 10;
            if (canvasHwnd_) MoveWindow(canvasHwnd_, px(pad), px(chartY), px(leftW), px(upperH), TRUE);
            MoveCtl(kIdAttrHdr, rightX, chartY + 4, std::max(80, rightW - 148), 22);
            MoveCtl(kIdClearSource, rightX + rightW - 138, chartY, 138, 26);
            MoveCtl(kIdAttrList, rightX, chartY + 30, rightW, std::max(80, upperH - 30));
            MoveCtl(kIdHotspotList, pad, listY, innerW, std::max(120, H - 12 - listY));
        }
        if (canvasHwnd_) InvalidateRect(canvasHwnd_, nullptr, FALSE);
        fitListColumns(ctl(kIdTypesList));
        fitListColumns(ctl(kIdLargeList));
        fitListColumns(ctl(kIdAttrList));
        fitListColumns(ctl(kIdHotspotList));
    }

    void ApplyViewVisibility() {
        auto show = [&](int id, bool v) { if (HWND c = ctl(id)) ShowWindow(c, v ? SW_SHOW : SW_HIDE); };
        for (int id : {kIdUp, kIdRootBtn, kIdToggleDiff, kIdMapInfo, kIdDetailTypes, kIdDetailLarge}) show(id, !growthView_);
        for (int id : {kIdTypesHdr, kIdTypesList}) show(id, !growthView_ && !detailLarge_);
        for (int id : {kIdLargeHdr, kIdLargeList}) show(id, !growthView_ && detailLarge_);
        highlight(kIdDetailTypes, !detailLarge_); highlight(kIdDetailLarge, detailLarge_);
        for (int id : {kIdBaseLbl, kIdBaseMode, kIdCustomSnap, kIdJumpTreemap, kIdAdvancedThresholds, kIdFilter, kIdThresholdSummary, kIdGrowthSummary, kIdAttrHdr, kIdAttrList, kIdClearSource, kIdHotspotList}) show(id, growthView_);
        for (int id : {kIdThrAbsLbl, kIdThrAbs, kIdThrRelLbl, kIdThrRelMin, kIdThrPctLbl, kIdThrRelPct, kIdThrAdded, kIdApplyThr}) show(id, growthView_ && thresholdsExpanded_);
        highlight(kIdAdvancedThresholds, thresholdsExpanded_);
        wchar_t thresholdValues[96]{};
        swprintf(thresholdValues, 96, L"%.2f MiB / %.2f MiB / %.2f%%", static_cast<double>(thresholds_.absoluteBytes) / kVisualMiB, static_cast<double>(thresholds_.relativeMinBytes) / kVisualMiB, thresholds_.relativePercent);
        set(kIdThresholdSummary, std::wstring(sysclean::i18n::Text(L"已应用：")) + thresholdValues + L" · " + sysclean::i18n::Text(thresholds_.includeAddedAsRelative ? L"计入新增项" : L"不计入新增项"));
        highlight(kIdTabTreemap, !growthView_);
        highlight(kIdTabGrowth, growthView_);
        UpdateActionButtons(); LayoutControls();
    }
    void ClearAttributionFilter(bool repopulateHotspots) {
        attributionFilter_.clear();
        set(kIdAttrHdr, sysclean::i18n::Text(L"归因来源汇总（净变化带符号）"));
        if (HWND lv = ctl(kIdAttrList)) {
            clearingAttrSelection_ = true;
            ListView_SetItemState(lv, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
            clearingAttrSelection_ = false;
        }
        if (repopulateHotspots) PopulateHotspotList();
    }

    void SwitchView(bool toGrowth, bool autoRelayout = true) {
        if (growthView_ == toGrowth) return;
        selectedPath_.clear();
        growthView_ = toGrowth; hoveredItemIdx_ = hoveredCrumbIdx_ = hoveredTrendIdx_ = -1;
        ApplyViewVisibility();
        if (autoRelayout && !growthView_ && hasCurrentSnap_ && (layout_.items.empty() || treemapStale_)) {
            treemapStale_ = false;
            StartRelayoutTreemap();
        }
    }

    void UpdateActionButtons() {
        bool b = busy(); auto en = [&](int id, bool v) { if (HWND h = ctl(id)) EnableWindow(h, v); };
        en(kIdRefresh, !b && !smoke_); en(kIdOpenDir, !smoke_ && !selectedPath_.empty() && PathExistsRaw(selectedPath_));
        en(kIdToggleDiff, !b && growthReport_.valid); set(kIdToggleDiff, treemapDiffMode_ ? sysclean::i18n::Text(L"当前快照") : sysclean::i18n::Text(L"差异视图"));
        en(kIdUp, !b && hasCurrentSnap_ && (treemapDiffMode_ ? diffNodeIdx_ : snapNodeIdx_) != 0);
        en(kIdRootBtn, !b && hasCurrentSnap_); en(kIdApplyThr, !b && metas_.size() >= 2);
        en(kIdBaseMode, !b && metas_.size() >= 2); en(kIdCustomSnap, !b && !metas_.empty());
        int hs = selected(kIdHotspotList); en(kIdJumpTreemap, !b && growthReport_.valid && hs >= 0 && static_cast<size_t>(hs) < displayedHotspots_.size());
    }

    void UpdateTreemapControls() {
        UpdateActionButtons();
        std::wstring info = (treemapDiffMode_ && growthReport_.valid)
            ? (sysclean::i18n::Text(L"差异视图：") + NodeLabelForDiff(growthReport_.diff, diffNodeIdx_))
            : (hasCurrentSnap_ ? (sysclean::i18n::Text(L"当前快照：") + NodeLabelForSnap(currentSnap_, snapNodeIdx_)) : L"");
        if (layout_.unaccountedBytes > 0) info += sysclean::i18n::Text(L" · 未计入差额 ") + FormatBytes(layout_.unaccountedBytes);
        set(kIdMapInfo, info);
    }

    void CanvasPlotRect(D2D1_RECT_F& mapRc, float& cw, float& ch) const {
        RECT rc{}; if (canvasHwnd_) GetClientRect(canvasHwnd_, &rc);
        cw = std::max(10.0f, (rc.right - rc.left) * 96.0f / static_cast<float>(dpi));
        ch = std::max(10.0f, (rc.bottom - rc.top) * 96.0f / static_cast<float>(dpi));
        mapRc = D2D1::RectF(0.0f, kBreadcrumbH, cw, std::max(kBreadcrumbH + 10.0f, ch - kLegendH));
    }

    void PopulateCustomSnapCombo() {
        HWND cb = ctl(kIdCustomSnap); SendMessageW(cb, CB_RESETCONTENT, 0, 0);
        for (const auto& m : metas_) {
            std::wstring s = FormatUnixDateTime(m.timestampUnix) + L"  (" + FormatBytes(m.rootTotalBytes) + L")";
            SendMessageW(cb, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(s.c_str()));
        }
        auto chosen = std::find_if(metas_.begin(), metas_.end(), [this](const SnapshotMeta& m) { return !initialBaselinePath_.empty() && m.filePath == initialBaselinePath_; });
        if (chosen != metas_.end()) SendMessageW(cb, CB_SETCURSEL, static_cast<WPARAM>(chosen - metas_.begin()), 0);
        else if (metas_.size() >= 2) SendMessageW(cb, CB_SETCURSEL, static_cast<WPARAM>(metas_.size() - 2), 0);
        else if (!metas_.empty()) SendMessageW(cb, CB_SETCURSEL, 0, 0);
    }

    void PopulateStatsLists() {
        HWND lvTypes = ctl(kIdTypesList);
        SendMessageW(lvTypes, WM_SETREDRAW, FALSE, 0);
        clear(kIdTypesList);
        for (const auto& ts : stats_.typeStats) row(kIdTypesList, {(ts.isUnknownSmallBucket) ? sysclean::i18n::Text(L"未知/小文件聚合") : ts.label, FormatBytes(ts.bytes), FormatPercent(ts.shareRatio), FormatCount(ts.fileCount)});
        SendMessageW(lvTypes, WM_SETREDRAW, TRUE, 0);
        fitListColumns(lvTypes);
        InvalidateRect(lvTypes, nullptr, FALSE);
        set(kIdTypesHdr, sysclean::i18n::Text(L"文件类型分布（共 ") + FormatBytes(stats_.totalBytes) + L"）" + (stats_.hasUnknownSmallBucket ? sysclean::i18n::Text(L" · 小文件 ") + FormatBytes(stats_.unknownSmallBytes) : L""));
        HWND lvLarge = ctl(kIdLargeList);
        SendMessageW(lvLarge, WM_SETREDRAW, FALSE, 0);
        clear(kIdLargeList);
        for (const VisualLargeFile& lf : stats_.topLargeFiles) row(kIdLargeList, {lf.name, FileCategoryLabel(lf.category), FormatBytes(lf.bytes), FormatPercent(lf.shareRatio), lf.relativePath.empty() ? lf.fullPath : lf.relativePath});
        SendMessageW(lvLarge, WM_SETREDRAW, TRUE, 0);
        fitListColumns(lvLarge);
        InvalidateRect(lvLarge, nullptr, FALSE);
        set(kIdLargeHdr, sysclean::i18n::Text(L"Top 100 大文件（已显示 ") + FormatCount(stats_.topLargeFiles.size()) + sysclean::i18n::Text(L" 个）"));
    }
    void PopulateGrowthLists() {
        HWND lvAttr = ctl(kIdAttrList);
        int keepAttrIdx = -1;
        SendMessageW(lvAttr, WM_SETREDRAW, FALSE, 0);
        clear(kIdAttrList);
        for (size_t i = 0; i < growthReport_.attributionTotals.size(); ++i) {
            const auto& a = growthReport_.attributionTotals[i];
            row(kIdAttrList, {a.label, FormatSignedSize(a.netDeltaBytes), FormatBytes(a.growthBytes), FormatBytes(a.shrinkBytes), FormatCount(a.hotspotCount)});
            if (!attributionFilter_.empty() && a.label == attributionFilter_) keepAttrIdx = static_cast<int>(i);
        }
        if (!attributionFilter_.empty()) {
            if (keepAttrIdx >= 0) {
                clearingAttrSelection_ = true;
                ListView_SetItemState(lvAttr, keepAttrIdx, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
                clearingAttrSelection_ = false;
            } else {
                ClearAttributionFilter(false);
            }
        }
        SendMessageW(lvAttr, WM_SETREDRAW, TRUE, 0);
        fitListColumns(lvAttr);
        InvalidateRect(lvAttr, nullptr, FALSE);
        if (growthReport_.valid) {
            wchar_t pb[32]{}; swprintf(pb, 32, L" (%.1f%%)", growthReport_.totalGrowthPercent);
            set(kIdGrowthSummary, sysclean::i18n::Text(L"基线 ") + baselineSel_.baselineDateText + sysclean::i18n::Text(L" → 当前 ") + baselineSel_.currentDateText + sysclean::i18n::Text(L"（间隔 ") + FormatDurationBrief(growthReport_.elapsedSeconds) + L"） · " + FormatBytes(growthReport_.oldTotalBytes) + L" → " + FormatBytes(growthReport_.newTotalBytes) + sysclean::i18n::Text(L" · 净变化 ") + FormatSignedSize(growthReport_.totalDeltaBytes) + pb);
        } else set(kIdGrowthSummary, !growthReport_.errorMessage.empty() ? growthReport_.errorMessage : (metas_.size() < 2 ? sysclean::i18n::Text(L"当前快照不足 2 份，无法对比异常增长；请再创建一份快照后再试。") : L""));
        PopulateHotspotList();
    }
    void PopulateHotspotList() {
        HWND lvHot = ctl(kIdHotspotList);
        SendMessageW(lvHot, WM_SETREDRAW, FALSE, 0);
        selectedPath_.clear();
        displayedHotspots_.clear(); clear(kIdHotspotList);
        if (growthReport_.valid) {
            auto accept = [&](const GrowthHotspot& h) { if (!attributionFilter_.empty() && h.attribution.label != attributionFilter_) return false; return hotspotFilter_ == 1 ? h.deltaBytes > 0 : (hotspotFilter_ == 2 ? h.deltaBytes < 0 : (hotspotFilter_ == 3 ? (h.isNew || h.status == DiffStatus::Added || h.status == DiffStatus::Removed) : true)); };
            for (const auto& h : growthReport_.growthHotspots) if (accept(h)) displayedHotspots_.push_back(h);
            for (const auto& h : growthReport_.shrinkHotspots) if (accept(h)) displayedHotspots_.push_back(h);
            for (const auto& h : displayedHotspots_) row(kIdHotspotList, {DiffStatusLabel(h.status), h.attribution.label.empty() ? AttributionSourceLabel(h.attribution.source) : h.attribution.label, FormatSignedSize(h.deltaBytes), FormatBytes(h.newBytes), FormatBytes(h.oldBytes), FormatGrowthPct(h.growthPercent, h.isNew, h.status), h.fullPath});
        }
        SendMessageW(lvHot, WM_SETREDRAW, TRUE, 0);
        fitListColumns(lvHot);
        InvalidateRect(lvHot, nullptr, FALSE);
        UpdateActionButtons();
    }

    TreemapOptions CurrentOpts() const {
        D2D1_RECT_F rc{}; float cw = 0, ch = 0; CanvasPlotRect(rc, cw, ch);
        return {std::max(100.0f, rc.right - rc.left), std::max(100.0f, rc.bottom - rc.top), 48, 120.0f};
    }

    void LoadSmokeData() {
        auto ds = BuildSyntheticDataset(root_);
        if (root_.empty()) { root_ = ds.root; set(kIdRootLabel, sysclean::i18n::Text(L"根目录：") + root_); }
        metas_ = ds.metas; smokeSnaps_ = std::move(ds.snaps);
        trend_ = BuildTrendFromMetadata(metas_, root_);
        currentSnap_ = smokeSnaps_.back(); baselineSnap_ = smokeSnaps_[1];
        hasCurrentSnap_ = hasBaselineSnap_ = true; baselineMode_ = BaselineMode::Days7;
        SendMessageW(ctl(kIdBaseMode), CB_SETCURSEL, 1, 0);
        baselineSel_ = SelectBaselineSnapshot(metas_, root_, baselineMode_, currentSnap_.timestampUnix);
        growthReport_ = AnalyzeGrowth(baselineSnap_, currentSnap_, thresholds_);
        layout_ = BuildTreemapLayout(currentSnap_, 0, CurrentOpts());
        treemapStale_ = false;
        stats_ = ComputeSubtreeFileStats(currentSnap_, 0, 100);
        ClearAttributionFilter(false);
        PopulateCustomSnapCombo(); PopulateStatsLists(); PopulateGrowthLists(); UpdateTreemapControls();
        set(kIdStatus, sysclean::i18n::Text(L"冒烟模式：已载入 4 份合成快照（无磁盘读写）。"));
        if (canvasHwnd_) InvalidateRect(canvasHwnd_, nullptr, FALSE);
    }

    struct LoadRes {
        std::vector<SnapshotMeta> metas; SpaceTrend trend; BaselineSelection sel;
        SpaceSnapshot curSnap, baseSnap; bool hasCur = false, hasBase = false;
        GrowthReport report; TreemapLayout layout; SubtreeFileStats stats; std::wstring error;
    };

    void StartLoadSnapshots() {
        if (busy()) return;
        if (root_.empty()) { set(kIdStatus, EmptySnapshotHint(root_)); return; }
        set(kIdStatus, sysclean::i18n::Text(L"正在异步读取快照与计算统计..."));
        auto opts = CurrentOpts(); auto rootCopy = root_; auto modeCopy = baselineMode_; auto thrCopy = thresholds_; auto baselinePathCopy = initialBaselinePath_;
        auto res = std::make_shared<LoadRes>();
        async([rootCopy, modeCopy, thrCopy, opts, baselinePathCopy, res]() {
            res->metas = ListSpaceSnapshots(DefaultSnapshotDirectory(), rootCopy);
            std::sort(res->metas.begin(), res->metas.end(), [](const SnapshotMeta& a, const SnapshotMeta& b) { return a.timestampUnix < b.timestampUnix; });
            if (res->metas.empty()) return;
            res->trend = BuildTrendFromMetadata(res->metas, rootCopy);
            std::wstring err; const auto& latest = res->metas.back();
            if (!LoadSpaceSnapshot(latest.filePath, res->curSnap, err)) { res->error = sysclean::i18n::Text(L"读取最新快照失败：") + err; return; }
            res->hasCur = true;
            res->layout = BuildTreemapLayout(res->curSnap, 0, opts);
            res->stats = ComputeSubtreeFileStats(res->curSnap, 0, 100);
            if (res->metas.size() >= 2) {
                res->sel = SelectBaselineSnapshot(res->metas, rootCopy, modeCopy, latest.timestampUnix, 0, baselinePathCopy);
                if (res->sel.found && LoadSpaceSnapshot(res->sel.baseline.filePath, res->baseSnap, err)) {
                    res->hasBase = true; res->report = AnalyzeGrowth(res->baseSnap, res->curSnap, thrCopy);
                } else if (!err.empty()) res->report.errorMessage = sysclean::i18n::Text(L"读取基线快照失败：") + err;
            }
        }, [this, res]() {
            metas_ = std::move(res->metas); trend_ = std::move(res->trend); baselineSel_ = std::move(res->sel);
            hasCurrentSnap_ = res->hasCur; hasBaselineSnap_ = res->hasBase;
            if (hasCurrentSnap_) currentSnap_ = std::move(res->curSnap);
            if (hasBaselineSnap_) baselineSnap_ = std::move(res->baseSnap);
            growthReport_ = std::move(res->report); layout_ = std::move(res->layout); stats_ = std::move(res->stats);
            treemapStale_ = false;
            snapNodeIdx_ = diffNodeIdx_ = 0; treemapDiffMode_ = false; selectedItemIdx_ = hoveredItemIdx_ = -1;
            ClearAttributionFilter(false);
            PopulateCustomSnapCombo(); PopulateStatsLists(); PopulateGrowthLists(); UpdateTreemapControls();
            if (!res->error.empty()) set(kIdStatus, res->error);
            else if (metas_.empty()) set(kIdStatus, sysclean::i18n::Text(L"未找到历史快照，请在「空间快照」页面先创建快照。"));
            else set(kIdStatus, sysclean::i18n::Text(L"已载入 ") + FormatCount(metas_.size()) + sysclean::i18n::Text(L" 份快照 · 最新：") + FormatUnixDateTime(metas_.back().timestampUnix) +
                                sysclean::i18n::Text(L" · 总计 ") + FormatBytes(currentSnap_.nodes.empty() ? 0 : currentSnap_.nodes[0].totalBytes));
            if (canvasHwnd_) InvalidateRect(canvasHwnd_, nullptr, FALSE);
        });
        UpdateActionButtons();
    }

    void ApplyHighlightAfterLayout(bool diffMode) {
        if (!diffMode || highlightDiffNodeIdx_ == kInvalidNode) return;
        selectedItemIdx_ = -1;
        for (size_t i = 0; i < layout_.items.size(); ++i)
            if (layout_.items[i].nodeIdx == highlightDiffNodeIdx_) { selectedItemIdx_ = static_cast<int>(i); break; }
        highlightDiffNodeIdx_ = kInvalidNode;
    }

    void StartRelayoutTreemap() {
        if (!hasCurrentSnap_) return;
        if (busy()) { pendingRelayout_ = true; return; }
        auto opts = CurrentOpts(); bool diffMode = treemapDiffMode_ && growthReport_.valid;
        uint32_t sNode = snapNodeIdx_, dNode = diffNodeIdx_;
        if (smoke_) {
            layout_ = diffMode ? BuildTreemapLayout(growthReport_.diff, dNode, opts) : BuildTreemapLayout(currentSnap_, sNode, opts);
            treemapStale_ = false;
            if (!diffMode) { stats_ = ComputeSubtreeFileStats(currentSnap_, sNode, 100); PopulateStatsLists(); }
            ApplyHighlightAfterLayout(diffMode); UpdateTreemapControls();
            if (canvasHwnd_) InvalidateRect(canvasHwnd_, nullptr, FALSE);
            return;
        }
        auto outL = std::make_shared<TreemapLayout>(); auto outS = std::make_shared<SubtreeFileStats>();
        auto* sp = &currentSnap_; auto* dp = &growthReport_.diff;
        set(kIdStatus, sysclean::i18n::Text(L"正在更新矩形图与统计..."));
        async([diffMode, sp, dp, sNode, dNode, opts, outL, outS]() {
            if (diffMode) *outL = BuildTreemapLayout(*dp, dNode, opts);
            else { *outL = BuildTreemapLayout(*sp, sNode, opts); *outS = ComputeSubtreeFileStats(*sp, sNode, 100); }
        }, [this, diffMode, outL, outS]() {
            layout_ = std::move(*outL);
            treemapStale_ = false;
            if (!diffMode) { stats_ = std::move(*outS); PopulateStatsLists(); }
            ApplyHighlightAfterLayout(diffMode); UpdateTreemapControls();
            set(kIdStatus, sysclean::i18n::Text(L"已更新视图：") + layout_.parentPath);
            if (canvasHwnd_) InvalidateRect(canvasHwnd_, nullptr, FALSE);
            if (pendingRelayout_) { pendingRelayout_ = false; StartRelayoutTreemap(); }
        });
        UpdateActionButtons();
    }

    void ApplyThresholdsAndAnalyze() {
        GrowthThresholds parsed{}; std::wstring err;
        bool incAdded = (SendMessageW(ctl(kIdThrAdded), BM_GETCHECK, 0, 0) == BST_CHECKED);
        if (!ParseThresholds(text(kIdThrAbs), text(kIdThrRelMin), text(kIdThrRelPct), incAdded, parsed, err)) { info(err); return; }
        thresholds_ = parsed;
        ApplyViewVisibility();
        if (metas_.size() < 2 || !hasCurrentSnap_ || busy()) return;
        std::wstring customPath;
        int cSel = static_cast<int>(SendMessageW(ctl(kIdCustomSnap), CB_GETCURSEL, 0, 0));
        if (baselineMode_ == BaselineMode::Custom && cSel >= 0 && static_cast<size_t>(cSel) < metas_.size()) { customPath = metas_[cSel].filePath; initialBaselinePath_ = customPath; }
        if (smoke_) {
            baselineSel_ = SelectBaselineSnapshot(metas_, root_, baselineMode_, currentSnap_.timestampUnix, 0, customPath);
            growthReport_ = GrowthReport{};
            if (baselineSel_.found) {
                bool ok = false;
                for (const auto& sn : smokeSnaps_) if (sn.filePath == baselineSel_.baseline.filePath) { baselineSnap_ = sn; ok = true; break; }
                if (ok) growthReport_ = AnalyzeGrowth(baselineSnap_, currentSnap_, thresholds_);
                else growthReport_.errorMessage = sysclean::i18n::Text(L"未找到匹配的合成基线快照。");
            } else growthReport_.errorMessage = baselineSel_.errorMessage;
            const bool wasDiff = treemapDiffMode_;
            diffNodeIdx_ = 0; selectedItemIdx_ = hoveredItemIdx_ = -1; highlightDiffNodeIdx_ = kInvalidNode;
            if (!growthReport_.valid && treemapDiffMode_) treemapDiffMode_ = false;
            treemapStale_ = true;
            if (wasDiff) layout_.items.clear();
            PopulateGrowthLists(); UpdateTreemapControls();
            if (!growthView_) StartRelayoutTreemap();
            else if (canvasHwnd_) InvalidateRect(canvasHwnd_, nullptr, FALSE);
            return;
        }
        struct AnalyzeRes { BaselineSelection sel; SpaceSnapshot base; bool loaded = false; GrowthReport rep; };
        auto res = std::make_shared<AnalyzeRes>();
        auto metasC = metas_; auto rootC = root_; auto modeC = baselineMode_; auto thrC = thresholds_;
        auto curTs = currentSnap_.timestampUnix; auto* curP = &currentSnap_;
        set(kIdStatus, sysclean::i18n::Text(L"正在按新基线与阈值分析异常增长..."));
        async([metasC, rootC, modeC, curTs, customPath, curP, thrC, res]() {
            res->sel = SelectBaselineSnapshot(metasC, rootC, modeC, curTs, 0, customPath);
            if (!res->sel.found) { res->rep.errorMessage = res->sel.errorMessage; return; }
            std::wstring le;
            if (!LoadSpaceSnapshot(res->sel.baseline.filePath, res->base, le)) { res->rep.errorMessage = sysclean::i18n::Text(L"读取基线快照失败：") + le; return; }
            res->loaded = true; res->rep = AnalyzeGrowth(res->base, *curP, thrC);
        }, [this, res]() {
            baselineSel_ = std::move(res->sel);
            if (res->loaded) { baselineSnap_ = std::move(res->base); hasBaselineSnap_ = true; }
            growthReport_ = std::move(res->rep);
            const bool wasDiff = treemapDiffMode_;
            diffNodeIdx_ = 0; selectedItemIdx_ = hoveredItemIdx_ = -1; highlightDiffNodeIdx_ = kInvalidNode;
            if (!growthReport_.valid && treemapDiffMode_) treemapDiffMode_ = false;
            treemapStale_ = true;
            if (wasDiff) layout_.items.clear();
            PopulateGrowthLists(); UpdateTreemapControls();
            set(kIdStatus, growthReport_.valid ? (sysclean::i18n::Text(L"异常增长分析完成：") + FormatCount(growthReport_.growthHotspots.size()) + sysclean::i18n::Text(L" 项增长 / ") +
                FormatCount(growthReport_.shrinkHotspots.size()) + sysclean::i18n::Text(L" 项缩减")) : growthReport_.errorMessage);
            if (!growthView_) StartRelayoutTreemap();
            else if (canvasHwnd_) InvalidateRect(canvasHwnd_, nullptr, FALSE);
        });
        UpdateActionButtons();
    }

    void DrillTo(uint32_t idx) {
        if (!hasCurrentSnap_) return;
        selectedItemIdx_ = hoveredItemIdx_ = -1;
        if (treemapDiffMode_ && growthReport_.valid) diffNodeIdx_ = (idx < growthReport_.diff.nodes.size()) ? idx : 0;
        else snapNodeIdx_ = (idx < currentSnap_.nodes.size()) ? idx : 0;
        StartRelayoutTreemap();
    }
    void DrillUp() {
        if (treemapDiffMode_ && growthReport_.valid && diffNodeIdx_ > 0 && diffNodeIdx_ < growthReport_.diff.nodes.size()) {
            uint32_t p = growthReport_.diff.nodes[diffNodeIdx_].parentIdx; DrillTo(p == kInvalidNode ? 0 : p);
        } else if (hasCurrentSnap_ && snapNodeIdx_ > 0 && snapNodeIdx_ < currentSnap_.nodes.size()) {
            uint32_t p = currentSnap_.nodes[snapNodeIdx_].parentIdx; DrillTo(p == kInvalidNode ? 0 : p);
        }
    }
    void JumpSelectedHotspotToTreemap() {
        int s = selected(kIdHotspotList);
        if (!growthReport_.valid || s < 0 || static_cast<size_t>(s) >= displayedHotspots_.size()) return;
        const auto& hs = displayedHotspots_[s];
        treemapDiffMode_ = true; diffNodeIdx_ = ResolveJumpDiffNode(growthReport_.diff, hs);
        highlightDiffNodeIdx_ = hs.diffNodeIdx;
        SwitchView(false, false);
        selectedPath_ = hs.fullPath;
        StartRelayoutTreemap();
    }
    void OpenPathInExplorer(const std::wstring& path) {
        if (smoke_ || path.empty()) return;
        if (IsDirectoryRaw(path)) { ShellExecuteW(hwnd, L"open", path.c_str(), nullptr, nullptr, SW_SHOWNORMAL); return; }
        if (PathExistsRaw(path)) { std::wstring a = L"/select,\"" + path + L"\""; ShellExecuteW(hwnd, L"open", L"explorer.exe", a.c_str(), nullptr, SW_SHOWNORMAL); return; }
        std::wstring p = GetParentDir(path);
        if (!p.empty() && IsDirectoryRaw(p)) ShellExecuteW(hwnd, L"open", p.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        else info(sysclean::i18n::Text(L"路径当前不存在：") + path);
    }

    int HitTestMap(float mx, float my) const {
        D2D1_RECT_F r{}; float cw = 0, ch = 0; CanvasPlotRect(r, cw, ch);
        if (mx < r.left || mx >= r.right || my < r.top || my >= r.bottom || layout_.width <= 0.0f || layout_.height <= 0.0f) return -1;
        return layout_.HitTest((mx - r.left) * layout_.width / (r.right - r.left), (my - r.top) * layout_.height / (r.bottom - r.top));
    }

    void OnCanvasMove(float mx, float my) {
        hoverX_ = mx; hoverY_ = my;
        if (growthView_) {
            int best = -1; float bd = 18.0f;
            for (size_t i = 0; i < trendPtsScreen_.size(); ++i) {
                float dx = std::abs(mx - trendPtsScreen_[i].x); if (dx < bd) { bd = dx; best = static_cast<int>(i); }
            }
            if (best != hoveredTrendIdx_) { hoveredTrendIdx_ = best; InvalidateRect(canvasHwnd_, nullptr, FALSE); }
            return;
        }
        int nc = -1;
        for (size_t i = 0; i < crumbSegs_.size(); ++i) {
            const auto& r = crumbSegs_[i].rect; if (mx >= r.left && mx <= r.right && my >= r.top && my <= r.bottom) { nc = static_cast<int>(i); break; }
        }
        int nh = HitTestMap(mx, my);
        if (nh != hoveredItemIdx_ || nc != hoveredCrumbIdx_) {
            hoveredItemIdx_ = nh; hoveredCrumbIdx_ = nc;
            if (nh >= 0 && static_cast<size_t>(nh) < layout_.items.size()) {
                const auto& it = layout_.items[nh];
                std::wstring line = it.label + L" · " + FormatBytes(it.bytes) + L" (" + FormatPercent(it.shareRatio) + L")";
                if (treemapDiffMode_) line += sysclean::i18n::Text(L" · 变化 ") + FormatSignedSize(it.deltaBytes);
                set(kIdMapInfo, line);
            } else if (nh < 0) UpdateTreemapControls();
        }
        InvalidateRect(canvasHwnd_, nullptr, FALSE);
    }

    void OnCanvasClick(float mx, float my, bool dbl) {
        if (growthView_) return;
        for (const auto& seg : crumbSegs_)
            if (mx >= seg.rect.left && mx <= seg.rect.right && my >= seg.rect.top && my <= seg.rect.bottom) { DrillTo(seg.nodeIdx); return; }
        int idx = HitTestMap(mx, my);
        if (idx < 0 || static_cast<size_t>(idx) >= layout_.items.size()) return;
        selectedItemIdx_ = idx; const auto& it = layout_.items[idx];
        selectedPath_ = it.fullPath; UpdateActionButtons();
        if (dbl && it.navigable && it.nodeIdx != kInvalidNode) { DrillTo(it.nodeIdx); return; }
        InvalidateRect(canvasHwnd_, nullptr, FALSE);
    }

    bool EnsureD2D() {
        if (!d2dFactory_ && FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &d2dFactory_))) return false;
        if (!dwFactory_) {
            if (FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory), reinterpret_cast<IUnknown**>(&dwFactory_)))) return false;
            const wchar_t* uiFont = sysclean::i18n::CurrentLanguage() == sysclean::i18n::Language::English
                                        ? L"Segoe UI"
                                        : L"Microsoft YaHei UI";
            auto mk = [&](float sz, DWRITE_FONT_WEIGHT w, DWRITE_TEXT_ALIGNMENT ha, IDWriteTextFormat** out) {
                dwFactory_->CreateTextFormat(uiFont, nullptr, w, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, sz, sysclean::i18n::LocaleName(), out);
                if (!*out) return;
                (*out)->SetTextAlignment(ha); (*out)->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER); (*out)->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
                DWRITE_TRIMMING tr{DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0}; IDWriteInlineObject* ell = nullptr;
                if (SUCCEEDED(dwFactory_->CreateEllipsisTrimmingSign(*out, &ell))) { (*out)->SetTrimming(&tr, ell); ell->Release(); }
            };
            mk(12.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_LEADING, &fmtBold_);
            mk(11.0f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_TEXT_ALIGNMENT_LEADING, &fmtSmall_);
            mk(13.0f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_TEXT_ALIGNMENT_CENTER, &fmtCenter_);
        }
        if (!rt_ && canvasHwnd_) {
            RECT rc{}; GetClientRect(canvasHwnd_, &rc);
            D2D1_RENDER_TARGET_PROPERTIES props = D2D1::RenderTargetProperties();
            props.dpiX = props.dpiY = static_cast<float>(dpi);
            auto sz = D2D1::SizeU(std::max(1L, rc.right - rc.left), std::max(1L, rc.bottom - rc.top));
            if (FAILED(d2dFactory_->CreateHwndRenderTarget(props, D2D1::HwndRenderTargetProperties(canvasHwnd_, sz), &rt_)) || !rt_) {
                SafeRelease(brush_); SafeRelease(rt_); return false;
            }
            if (FAILED(rt_->CreateSolidColorBrush(D2D1::ColorF(1, 1, 1), &brush_)) || !brush_) {
                SafeRelease(brush_); SafeRelease(rt_); return false;
            }
        }
        if (!rt_ || !brush_ || !fmtSmall_ || !fmtBold_ || !fmtCenter_) {
            SafeRelease(brush_); SafeRelease(rt_); return false;
        }
        return true;
    }

    void ReleaseD2D() { SafeRelease(brush_); SafeRelease(rt_); SafeRelease(fmtBold_); SafeRelease(fmtSmall_); SafeRelease(fmtCenter_); SafeRelease(dwFactory_); SafeRelease(d2dFactory_); }
    void DrawStr(const std::wstring& s, const D2D1_RECT_F& r, IDWriteTextFormat* f, const D2D1_COLOR_F& c) { if (!s.empty()) { brush_->SetColor(c); rt_->DrawTextW(s.c_str(), static_cast<UINT32>(s.size()), f, r, brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP); } }
    void DrawTipBox(float tx, float ty, float tw, float th, const std::wstring& l1, const std::wstring& l2) {
        brush_->SetColor(Hex(dark ? 0x0F172A : 0x1E293B, 0.94f).ToD2D());
        rt_->FillRoundedRectangle(D2D1::RoundedRect({tx, ty, tx + tw, ty + th}, 6, 6), brush_);
        brush_->SetColor(pal_.accent.ToD2D());
        rt_->DrawRoundedRectangle(D2D1::RoundedRect({tx, ty, tx + tw, ty + th}, 6, 6), brush_, 1.0f);
        if (l2.empty()) DrawStr(l1, {tx + 8, ty, tx + tw - 8, ty + th}, fmtSmall_, {1, 1, 1, 1});
        else { DrawStr(l1, {tx + 8, ty + 4, tx + tw - 8, ty + 22}, fmtBold_, {1, 1, 1, 1}); DrawStr(l2, {tx + 8, ty + 23, tx + tw - 8, ty + 41}, fmtSmall_, Hex(0xCBD5E1).ToD2D()); }
    }

    void PaintCanvas() {
        if (!EnsureD2D()) return;
        rt_->BeginDraw(); rt_->Clear(pal_.cardBg.ToD2D());
        if (growthView_) PaintTrend(); else PaintTreemap();
        RECT parent{}; GetClientRect(hwnd, &parent);
        if (!growthView_ && MulDiv(parent.right - parent.left, 96, dpi) - 24 >= 1080) {
            RECT canvas{}; GetClientRect(canvasHwnd_, &canvas); float x = canvas.right * 96.0f / dpi;
            float y = canvas.bottom * 48.0f / dpi; brush_->SetColor(pal_.border.ToD2D());
            rt_->DrawLine({x - 4, y - 18}, {x - 4, y + 18}, brush_, 2.0f);
        }
        if (rt_->EndDraw() == D2DERR_RECREATE_TARGET) { SafeRelease(brush_); SafeRelease(rt_); InvalidateRect(canvasHwnd_, nullptr, FALSE); }
    }

    void PaintTreemap() {
        D2D1_RECT_F mapRc{}; float cw = 0, ch = 0; CanvasPlotRect(mapRc, cw, ch);
        crumbSegs_.clear();
        brush_->SetColor(pal_.headerBg.ToD2D()); rt_->FillRectangle(D2D1::RectF(0, 0, cw, kBreadcrumbH), brush_);
        brush_->SetColor(pal_.border.ToD2D()); rt_->DrawLine({0, kBreadcrumbH}, {cw, kBreadcrumbH}, brush_, 1.0f);
        float bx = 8.0f;
        for (size_t i = 0; i < layout_.breadcrumbs.size() && bx < cw - 20.0f; ++i) {
            uint32_t ni = layout_.breadcrumbs[i];
            std::wstring seg = (treemapDiffMode_ && growthReport_.valid) ? NodeLabelForDiff(growthReport_.diff, ni) : NodeLabelForSnap(currentSnap_, ni);
            if (seg.size() > 26) seg = seg.substr(0, 23) + L"...";
            float w = std::min(cw - bx - 10.0f, std::max(36.0f, static_cast<float>(seg.size()) * 7.5f + 12.0f));
            D2D1_RECT_F sr{bx, 3.0f, bx + w, kBreadcrumbH - 3.0f};
            if (static_cast<int>(i) == hoveredCrumbIdx_) { brush_->SetColor(pal_.accentSoft.ToD2D()); rt_->FillRoundedRectangle(D2D1::RoundedRect(sr, 4, 4), brush_); }
            DrawStr(seg, sr, fmtSmall_, (i + 1 == layout_.breadcrumbs.size()) ? pal_.textPrimary.ToD2D() : pal_.accent.ToD2D());
            crumbSegs_.push_back({ni, seg, sr}); bx += w + 2.0f;
            if (i + 1 < layout_.breadcrumbs.size() && bx < cw - 20.0f) { DrawStr(L"›", {bx, 3, bx + 10, kBreadcrumbH - 3}, fmtSmall_, pal_.textMuted.ToD2D()); bx += 12.0f; }
        }
        if (!hasCurrentSnap_ || layout_.items.empty()) {
            fmtCenter_->SetWordWrapping(DWRITE_WORD_WRAPPING_WRAP);
            DrawStr(hasCurrentSnap_ ? sysclean::i18n::Text(L"该目录为空或没有可显示的数据。") : EmptySnapshotHint(root_),
                    {24, mapRc.top + 20, cw - 24, mapRc.bottom - 20}, fmtCenter_, pal_.textSecondary.ToD2D());
            fmtCenter_->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
        } else {
            float sx = (mapRc.right - mapRc.left) / std::max(1.0f, layout_.width), sy = (mapRc.bottom - mapRc.top) / std::max(1.0f, layout_.height);
            for (size_t i = 0; i < layout_.items.size(); ++i) {
                const auto& it = layout_.items[i];
                D2D1_RECT_F r{mapRc.left + it.rect.x * sx + 1, mapRc.top + it.rect.y * sy + 1,
                              mapRc.left + (it.rect.x + it.rect.w) * sx - 1, mapRc.top + (it.rect.y + it.rect.h) * sy - 1};
                if (r.right <= r.left || r.bottom <= r.top) continue;
                const D2D1_COLOR_F fillCol = TreemapItemFill(it, treemapDiffMode_, dark);
                brush_->SetColor(fillCol); rt_->FillRectangle(r, brush_);
                bool sel = static_cast<int>(i) == selectedItemIdx_, hov = static_cast<int>(i) == hoveredItemIdx_;
                brush_->SetColor(sel ? Hex(0xFFFFFF).ToD2D() : (hov ? Hex(0xFDE047).ToD2D() : pal_.cardBg.ToD2D()));
                rt_->DrawRectangle(r, brush_, sel ? 2.5f : (hov ? 2.0f : 1.0f));
                if (r.right - r.left >= 50.0f && r.bottom - r.top >= 22.0f) {
                    const float lum = 0.2126f * fillCol.r + 0.7152f * fillCol.g + 0.0722f * fillCol.b;
                    const D2D1_COLOR_F fgCol = (lum > 0.45f) ? Hex(0x0F172A).ToD2D(0.96f) : Hex(0xF8FAFC).ToD2D(0.96f);
                    const D2D1_COLOR_F subCol = (lum > 0.45f) ? Hex(0x1E293B).ToD2D(0.88f) : Hex(0xE2E8F0).ToD2D(0.88f);
                    DrawStr(it.label, {r.left + 5, r.top + 3, r.right - 5, r.top + 20}, fmtBold_, fgCol);
                    if (r.bottom - r.top >= 40.0f) {
                        std::wstring sub = (treemapDiffMode_ && it.deltaBytes != 0)
                            ? (FormatSignedSize(it.deltaBytes) + L" (" + FormatBytes(it.bytes) + L")")
                            : (FormatBytes(it.bytes) + L" · " + FormatPercent(it.shareRatio));
                        DrawStr(sub, {r.left + 5, r.top + 21, r.right - 5, r.top + 37}, fmtSmall_, subCol);
                    }
                }
            }
        }
        float ly = mapRc.bottom;
        brush_->SetColor(pal_.headerBg.ToD2D()); rt_->FillRectangle({0, ly, cw, ch}, brush_);
        brush_->SetColor(pal_.border.ToD2D()); rt_->DrawLine({0, ly}, {cw, ly}, brush_, 1.0f);
        struct Legend { const wchar_t* name; D2D1_COLOR_F col; };
        std::vector<Legend> legs = treemapDiffMode_
            ? std::vector<Legend>{{sysclean::i18n::Text(L"新增"), Hex(dark ? 0xD97706 : 0xF59E0B).ToD2D()}, {sysclean::i18n::Text(L"增长"), Hex(dark ? 0xDC2626 : 0xEF4444).ToD2D()}, {sysclean::i18n::Text(L"缩减"), Hex(dark ? 0x059669 : 0x10B981).ToD2D()}, {sysclean::i18n::Text(L"移除"), Hex(dark ? 0x475569 : 0x64748B).ToD2D()}, {sysclean::i18n::Text(L"未变"), Hex(dark ? 0x334155 : 0x94A3B8).ToD2D()}}
            : std::vector<Legend>{{sysclean::i18n::Text(L"目录"), Hex(dark ? 0x2563EB : 0x3B82F6).ToD2D()}, {sysclean::i18n::Text(L"视频"), CategoryColor(VisualFileCategory::Video, dark)}, {sysclean::i18n::Text(L"镜像"), CategoryColor(VisualFileCategory::DiskImage, dark)}, {sysclean::i18n::Text(L"压缩包"), CategoryColor(VisualFileCategory::Archive, dark)}, {sysclean::i18n::Text(L"数据库"), CategoryColor(VisualFileCategory::Database, dark)}, {sysclean::i18n::Text(L"程序"), CategoryColor(VisualFileCategory::Executable, dark)}, {sysclean::i18n::Text(L"代码"), CategoryColor(VisualFileCategory::Code, dark)}, {sysclean::i18n::Text(L"日志"), CategoryColor(VisualFileCategory::Log, dark)}, {sysclean::i18n::Text(L"小文件/其他"), Hex(dark ? 0x475569 : 0x64748B).ToD2D()}};
        float lx = 10.0f, ry = ly + 6.0f;
        for (const auto& e : legs) {
            float ew = static_cast<float>(wcslen(e.name)) * 11.0f + 24.0f;
            if (lx + ew > cw - 8.0f) { lx = 10.0f; ry += 18.0f; }
            brush_->SetColor(e.col); rt_->FillRoundedRectangle(D2D1::RoundedRect({lx, ry + 3, lx + 11, ry + 14}, 2, 2), brush_);
            DrawStr(e.name, {lx + 15, ry, lx + ew, ry + 16}, fmtSmall_, pal_.textSecondary.ToD2D()); lx += ew + 6.0f;
        }
        if (hoveredItemIdx_ >= 0 && static_cast<size_t>(hoveredItemIdx_) < layout_.items.size()) {
            const auto& it = layout_.items[hoveredItemIdx_];
            std::wstring l1 = it.label + L"  [" + (it.kind == VisualItemKind::Directory ? sysclean::i18n::Text(L"目录") : FileCategoryLabel(it.fileCategory)) + L"]";
            std::wstring l2 = FormatBytes(it.bytes) + sysclean::i18n::Text(L" · 占比 ") + FormatPercent(it.shareRatio) + L" · " + FormatCount(it.fileCount) + sysclean::i18n::Text(L" 文件");
            if (treemapDiffMode_) l2 += L" · " + FormatSignedSize(it.deltaBytes);
            DrawTipBox(std::clamp(hoverX_ + 14.0f, 4.0f, std::max(4.0f, cw - 280.0f)),
                       std::clamp(hoverY_ + 14.0f, mapRc.top + 4.0f, std::max(mapRc.top + 4.0f, mapRc.bottom - 50.0f)), 276.0f, 46.0f, l1, l2);
        }
        brush_->SetColor(pal_.border.ToD2D()); rt_->DrawRectangle({0.5f, 0.5f, cw - 0.5f, ch - 0.5f}, brush_, 1.0f);
    }

    void PaintTrend() {
        RECT rc{}; GetClientRect(canvasHwnd_, &rc);
        float cw = std::max(10.0f, (rc.right - rc.left) * 96.0f / static_cast<float>(dpi));
        float ch = std::max(10.0f, (rc.bottom - rc.top) * 96.0f / static_cast<float>(dpi));
        trendPtsScreen_.clear();
        DrawStr(sysclean::i18n::Text(L"空间占用趋势（按实际快照日期）"), {12, 4, cw - 12, 24}, fmtBold_, pal_.textPrimary.ToD2D());
        if (trend_.points.size() < 2) {
            fmtCenter_->SetWordWrapping(DWRITE_WORD_WRAPPING_WRAP);
            DrawStr(metas_.empty() ? EmptySnapshotHint(root_) : sysclean::i18n::Text(L"至少需要 2 份快照才能绘制趋势曲线。"),
                    {20, 30, cw - 20, ch - 12}, fmtCenter_, pal_.textSecondary.ToD2D());
            fmtCenter_->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
            brush_->SetColor(pal_.border.ToD2D()); rt_->DrawRectangle({0.5f, 0.5f, cw - 0.5f, ch - 0.5f}, brush_, 1.0f);
            return;
        }
        const float padL = 74.0f, padR = 20.0f, padT = 32.0f, padB = 34.0f;
        float plotW = std::max(20.0f, cw - padL - padR), plotH = std::max(20.0f, ch - padT - padB);
        uint64_t minB = trend_.minBytes, maxB = trend_.maxBytes;
        if (maxB <= minB) { maxB += 100ULL * kVisualMiB; minB = minB > 100ULL * kVisualMiB ? minB - 100ULL * kVisualMiB : 0; }
        uint64_t span = maxB - minB; minB = minB > span / 10 ? minB - span / 10 : 0; maxB += span / 10;
        double range = static_cast<double>(std::max<uint64_t>(1, maxB - minB));
        for (int g = 0; g <= 2; ++g) {
            float gy = padT + plotH * g / 2.0f;
            brush_->SetColor(pal_.divider.ToD2D()); rt_->DrawLine({padL, gy}, {padL + plotW, gy}, brush_, 1.0f);
            DrawStr(FormatBytes(maxB - static_cast<uint64_t>(range * g / 2.0)), {6, gy - 9, padL - 6, gy + 9}, fmtSmall_, pal_.textMuted.ToD2D());
        }
        const size_t n = trend_.points.size(), step = n <= 6 ? 1 : n / 5;
        for (size_t i = 0; i < n; ++i) {
            const uint64_t firstTs = trend_.points.front().timestampUnix, lastTs = trend_.points.back().timestampUnix;
            float fx = lastTs > firstTs ? static_cast<float>(static_cast<double>(trend_.points[i].timestampUnix - firstTs) / static_cast<double>(lastTs - firstTs)) : 0.5f;
            float fy = static_cast<float>(static_cast<double>(maxB - trend_.points[i].totalBytes) / range);
            trendPtsScreen_.push_back({padL + fx * plotW, padT + std::clamp(fy, 0.0f, 1.0f) * plotH});
        }
        brush_->SetColor(pal_.accent.ToD2D());
        for (size_t i = 1; i < n; ++i) rt_->DrawLine(trendPtsScreen_[i - 1], trendPtsScreen_[i], brush_, 2.2f);
        for (size_t i = 0; i < n; ++i) {
            bool hov = static_cast<int>(i) == hoveredTrendIdx_;
            brush_->SetColor(hov ? Hex(0xFBBF24).ToD2D() : pal_.accent.ToD2D());
            rt_->FillEllipse({trendPtsScreen_[i], hov ? 5.5f : 3.8f, hov ? 5.5f : 3.8f}, brush_);
            if (i == 0 || i + 1 == n || i % step == 0) {
                const auto& d = trend_.points[i].shortDateText.empty() ? trend_.points[i].dateText : trend_.points[i].shortDateText;
                float tx = std::clamp(trendPtsScreen_[i].x - 24.0f, 4.0f, cw - 52.0f);
                DrawStr(d, {tx, padT + plotH + 6, tx + 52, padT + plotH + 24}, fmtSmall_, pal_.textMuted.ToD2D());
            }
        }
        if (hoveredTrendIdx_ >= 0 && static_cast<size_t>(hoveredTrendIdx_) < n) {
            const auto& tp = trend_.points[hoveredTrendIdx_];
            std::wstring tip = tp.dateText + L" · " + FormatBytes(tp.totalBytes) + sysclean::i18n::Text(L" · 较上次 ") + FormatSignedSize(tp.deltaFromPrevBytes);
            DrawTipBox(std::clamp(trendPtsScreen_[hoveredTrendIdx_].x - 135.0f, 6.0f, std::max(6.0f, cw - 276.0f)),
                       std::max(padT, trendPtsScreen_[hoveredTrendIdx_].y - 34.0f), 270.0f, 26.0f, tip, L"");
        }
        brush_->SetColor(pal_.border.ToD2D()); rt_->DrawRectangle({0.5f, 0.5f, cw - 0.5f, ch - 0.5f}, brush_, 1.0f);
    }

    std::wstring root_, selectedPath_, attributionFilter_, initialBaselinePath_;
    bool detailLarge_ = false, thresholdsExpanded_ = false, draggingSplitter_ = false;
    bool clearingAttrSelection_ = false, treemapStale_ = false;
    float splitRatio_ = 0.64f;
    bool growthView_ = false, smoke_ = false, initialized_ = false, pendingRelayout_ = false, treemapDiffMode_ = false, trackingLeave_ = false;
    bool hasCurrentSnap_ = false, hasBaselineSnap_ = false;
    Palette pal_{};
    HWND canvasHwnd_{};
    ID2D1Factory* d2dFactory_{}; IDWriteFactory* dwFactory_{}; ID2D1HwndRenderTarget* rt_{};
    ID2D1SolidColorBrush* brush_{}; IDWriteTextFormat* fmtBold_{}; IDWriteTextFormat* fmtSmall_{}; IDWriteTextFormat* fmtCenter_{};
    std::vector<SnapshotMeta> metas_; std::vector<SpaceSnapshot> smokeSnaps_;
    SpaceTrend trend_; SpaceSnapshot currentSnap_, baselineSnap_;
    BaselineMode baselineMode_ = BaselineMode::Prior; BaselineSelection baselineSel_;
    GrowthThresholds thresholds_; GrowthReport growthReport_;
    TreemapLayout layout_; SubtreeFileStats stats_; std::vector<GrowthHotspot> displayedHotspots_;
    int hotspotFilter_ = 0, selectedItemIdx_ = -1, hoveredItemIdx_ = -1, hoveredCrumbIdx_ = -1, hoveredTrendIdx_ = -1;
    uint32_t snapNodeIdx_ = 0, diffNodeIdx_ = 0, highlightDiffNodeIdx_ = kInvalidNode;
    float hoverX_ = 0.0f, hoverY_ = 0.0f;
    std::vector<BreadcrumbSeg> crumbSegs_; std::vector<D2D1_POINT_2F> trendPtsScreen_;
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
