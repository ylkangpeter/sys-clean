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

