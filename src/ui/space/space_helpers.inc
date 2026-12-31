namespace space_ui {

inline float MeasureTextW(IDWriteFactory* factory, IDWriteTextFormat* fmt, const std::wstring& text, float maxW = 1000.0f) {
    if (!factory || !fmt || text.empty()) return 0.0f;
    IDWriteTextLayout* layout = nullptr;
    float w = static_cast<float>(text.size()) * 8.0f;
    if (SUCCEEDED(factory->CreateTextLayout(text.c_str(), static_cast<UINT32>(text.size()), fmt, maxW, 40.0f, &layout)) && layout) {
        DWRITE_TEXT_METRICS m = {};
        if (SUCCEEDED(layout->GetMetrics(&m))) w = m.widthIncludingTrailingWhitespace;
        layout->Release();
    }
    return w;
}

inline uint64_t AbsInt64(int64_t v) {
    return v < 0 ? (0ULL - static_cast<uint64_t>(v)) : static_cast<uint64_t>(v);
}

inline std::wstring MiddleEllipsis(const std::wstring& s, size_t maxChars) {
    if (maxChars < 8 || s.size() <= maxChars) return s;
    size_t head = std::max<size_t>(3, maxChars / 3);
    size_t tail = maxChars - head - 1;
    if (tail >= s.size()) return s;
    return s.substr(0, head) + L"…" + s.substr(s.size() - tail);
}

inline std::wstring FormatExactBytes(uint64_t bytes) {
    std::wstring raw = std::to_wstring(bytes);
    std::wstring out;
    out.reserve(raw.size() + raw.size() / 3 + 4);
    for (size_t i = 0; i < raw.size(); ++i) {
        if (i > 0 && (raw.size() - i) % 3 == 0) out.push_back(L',');
        out.push_back(raw[i]);
    }
    out += L" B";
    return out;
}

inline std::wstring FormatPercent1(double ratio) {
    wchar_t buf[32] = {};
    swprintf(buf, 32, L"%.1f%%", std::clamp(ratio, 0.0, 1.0) * 100.0);
    return buf;
}

inline std::wstring FormatGrowthPctSafe(double pct, bool isNew, DiffStatus st) {
    if (isNew || st == DiffStatus::Added) return sysclean::i18n::Text(L"新增");
    if (st == DiffStatus::Removed) return sysclean::i18n::Text(L"移除");
    if (!std::isfinite(pct)) return L"—";
    wchar_t buf[32] = {};
    swprintf(buf, 32, L"%.1f%%", pct);
    return buf;
}

inline const wchar_t* DiffStatusSym(DiffStatus st) {
    switch (st) {
        case DiffStatus::Grew: return L"▲";
        case DiffStatus::Shrank: return L"▼";
        case DiffStatus::Added: return L"+";
        case DiffStatus::Removed: return L"−";
        default: return L"·";
    }
}

inline const wchar_t* DiffStatusText(DiffStatus st) {
    switch (st) {
        case DiffStatus::Grew: return sysclean::i18n::Text(L"增长");
        case DiffStatus::Shrank: return sysclean::i18n::Text(L"缩减");
        case DiffStatus::Added: return sysclean::i18n::Text(L"新增");
        case DiffStatus::Removed: return sysclean::i18n::Text(L"移除");
        default: return sysclean::i18n::Text(L"未变");
    }
}

inline Color DiffStatusColor(DiffStatus st, const Palette& p) {
    switch (st) {
        case DiffStatus::Grew: return p.deep;
        case DiffStatus::Shrank: return p.safe;
        case DiffStatus::Added: return p.moderate;
        case DiffStatus::Removed: return p.textSecondary;
        default: return p.textMuted;
    }
}

inline Color VisualCatColor(VisualFileCategory c, bool dark) {
    static constexpr uint32_t kD[] = {0x64748B,0x38BDF8,0x2DD4BF,0xF472B6,0xFBBF24,0x60A5FA,0x34D399,0xFB923C,0xA78BFA,0x818CF8,0x94A3B8,0xE879F9};
    static constexpr uint32_t kL[] = {0x94A3B8,0x0284C7,0x0D9488,0xDB2777,0xD97706,0x2563EB,0x059669,0xEA580C,0x7C3AED,0x4F46E5,0x64748B,0xA21CAF};
    size_t i = static_cast<size_t>(c);
    return Hex((dark ? kD : kL)[i < 12 ? i : 0]);
}

inline Color TreemapFill(const TreemapItem& it, bool diffMode, bool dark) {
    if (diffMode) {
        static constexpr uint32_t kD[] = {0x334155, 0xC83E4D, 0x1E8A6A, 0xB8822A, 0x475569};
        static constexpr uint32_t kL[] = {0x94A3B8, 0xDC2626, 0x059669, 0xD97706, 0x64748B};
        size_t i = static_cast<size_t>(it.diffStatus);
        return Hex((dark ? kD : kL)[i < 5 ? i : 0], 0.86f);
    }
    if (it.kind == VisualItemKind::Directory) return Hex(dark ? 0x2B5B9E : 0x3B82F6, 0.84f);
    if (it.kind == VisualItemKind::SmallFilesGroup || it.kind == VisualItemKind::OtherGroup) return Hex(dark ? 0x455166 : 0x64748B, 0.82f);
    return VisualCatColor(it.fileCategory, dark);
}

inline bool IsLightFill(const Color& c) {
    return (0.2126f * c.r + 0.7152f * c.g + 0.0722f * c.b) > 0.45f;
}

inline bool CopyTextToClipboard(HWND hwnd, const std::wstring& text) {
    if (text.empty()) return false;
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!mem) return false;
    void* dst = GlobalLock(mem);
    if (!dst) { GlobalFree(mem); return false; }
    memcpy(dst, text.c_str(), bytes);
    GlobalUnlock(mem);
    if (!OpenClipboard(hwnd)) { GlobalFree(mem); return false; }
    bool ok = EmptyClipboard() && SetClipboardData(CF_UNICODETEXT, mem) != nullptr;
    CloseClipboard();
    if (!ok) GlobalFree(mem);
    return ok;
}

inline bool IsPotentialLocalPath(const std::wstring& path) {
    if (path.empty()) return false;
    return !StartsWithI(path, L"WSL://") && !StartsWithI(path, L"synthetic://");
}

inline bool IsValidExistingPath(const std::wstring& path) {
    if (!IsPotentialLocalPath(path)) return false;
    return PathExistsRaw(path);
}

inline std::wstring JoinSubPath(const std::wstring& base, const std::wstring& name) {
    if (base.empty()) return name;
    if (base.back() == L'\\' || base.back() == L'/') return base + name;
    return base + L"\\" + name;
}

inline uint32_t FindSnapNodeForDiff(const SpaceSnapshot& snap, const DiffTree& diff, uint32_t diffIdx) {
    if (snap.nodes.empty() || diff.nodes.empty() || diffIdx >= diff.nodes.size()) return 0;
    auto chain = diff.BuildBreadcrumbChain(diffIdx);
    uint32_t cur = 0;
    for (size_t i = 1; i < chain.size(); ++i) {
        const auto& dn = diff.nodes[chain[i]];
        if (dn.isSmallFilesAggregate) return cur;
        uint32_t found = kInvalidNode;
        for (uint32_t c = snap.nodes[cur].firstChildIdx; c != kInvalidNode; c = snap.nodes[c].nextSiblingIdx) {
            if (EqualsI(snap.NodeNameWide(c), dn.name)) { found = c; break; }
        }
        if (found == kInvalidNode) return cur;
        cur = found;
    }
    return cur;
}

inline SubtreeFileStats BuildStatsFromDiffFallback(const DiffTree& diff, uint32_t nodeIdx) {
    SubtreeFileStats st;
    if (diff.nodes.empty() || nodeIdx >= diff.nodes.size()) return st;
    const auto& root = diff.nodes[nodeIdx];
    st.rootNodeIdx = nodeIdx;
    st.rootPath = diff.BuildFullPath(nodeIdx);
    st.totalBytes = root.newBytes;
    st.totalFiles = root.newFiles;

    std::vector<uint64_t> catBytes(12, 0);
    std::vector<uint32_t> catFiles(12, 0);
    uint64_t smallBytes = 0;
    uint32_t smallFiles = 0;
    std::vector<uint32_t> stack;
    for (uint32_t ci : root.children) stack.push_back(ci);
    while (!stack.empty()) {
        uint32_t idx = stack.back(); stack.pop_back();
        if (idx >= diff.nodes.size()) continue;
        const auto& n = diff.nodes[idx];
        if (n.isSmallFilesAggregate) {
            smallBytes += n.newBytes;
            smallFiles += n.newFiles;
        } else if (n.isFile || n.children.empty()) {
            VisualFileCategory vc = n.isFile ? ClassifyFileExtension(n.name) : VisualFileCategory::Unknown;
            size_t ci = static_cast<size_t>(vc);
            if (ci < 12) { catBytes[ci] += n.newBytes; catFiles[ci] += std::max<uint32_t>(1, n.newFiles); }
            VisualLargeFile lf;
            lf.nodeIdx = idx;
            lf.name = n.name;
            lf.fullPath = diff.BuildFullPath(idx);
            lf.relativePath = diff.BuildRelativePath(idx);
            lf.category = vc;
            lf.bytes = n.newBytes;
            lf.shareRatio = st.totalBytes > 0 ? static_cast<double>(n.newBytes) / static_cast<double>(st.totalBytes) : 0.0;
            st.topLargeFiles.push_back(std::move(lf));
        } else {
            for (uint32_t ci : n.children) stack.push_back(ci);
        }
    }
    std::sort(st.topLargeFiles.begin(), st.topLargeFiles.end(),
              [](const VisualLargeFile& a, const VisualLargeFile& b) { return a.bytes > b.bytes; });
    if (st.topLargeFiles.size() > 100) st.topLargeFiles.resize(100);

    for (size_t i = 0; i < 12; ++i) {
        if (catBytes[i] == 0) continue;
        FileTypeStat ts;
        ts.category = static_cast<VisualFileCategory>(i);
        ts.label = sysclean::i18n::Display(FileCategoryLabel(ts.category));
        ts.bytes = catBytes[i];
        ts.fileCount = catFiles[i];
        ts.shareRatio = st.totalBytes > 0 ? static_cast<double>(catBytes[i]) / static_cast<double>(st.totalBytes) : 0.0;
        st.typeStats.push_back(std::move(ts));
    }
    if (smallBytes > 0) {
        FileTypeStat ts;
        ts.isUnknownSmallBucket = true;
        ts.label = sysclean::i18n::Text(L"小文件聚合");
        ts.bytes = smallBytes;
        ts.fileCount = smallFiles;
        ts.shareRatio = st.totalBytes > 0 ? static_cast<double>(smallBytes) / static_cast<double>(st.totalBytes) : 0.0;
        st.typeStats.push_back(std::move(ts));
    }
    std::sort(st.typeStats.begin(), st.typeStats.end(),
              [](const FileTypeStat& a, const FileTypeStat& b) { return a.bytes > b.bytes; });
    return st;
}

inline GrowthReport BuildGrowthFromDiffFallback(const DiffTree& diff, const GrowthThresholds& thr) {
    GrowthReport rep;
    rep.thresholds = thr;
    rep.normalizedRootPath = diff.rootPath;
    rep.oldTimestampUnix = diff.oldTimestampUnix;
    rep.newTimestampUnix = diff.newTimestampUnix;
    rep.elapsedSeconds = (diff.newTimestampUnix > diff.oldTimestampUnix) ? (diff.newTimestampUnix - diff.oldTimestampUnix) : 0;
    if (!diff.hasBaseline || diff.nodes.empty()) {
        rep.valid = false;
        rep.errorMessage = sysclean::i18n::Text(L"当前仅有一份快照，请再创建一份以建立对比基线。");
        return rep;
    }
    rep.valid = true;
    const auto& root = diff.nodes[0];
    rep.oldTotalBytes = root.oldBytes;
    rep.newTotalBytes = root.newBytes;
    rep.totalDeltaBytes = root.deltaBytes;
    rep.totalGrowthPercent = root.oldBytes > 0 ? (static_cast<double>(root.deltaBytes) * 100.0 / static_cast<double>(root.oldBytes)) : 0.0;

    auto addSpot = [&](const DiffHotspot& h, bool shrink) {
        GrowthHotspot gh;
        gh.diffNodeIdx = h.diffNodeIdx;
        gh.relativePath = h.relativePath;
        gh.fullPath = JoinSubPath(diff.rootPath, h.relativePath);
        gh.deltaBytes = h.deltaBytes;
        gh.newBytes = h.newBytes;
        if (h.diffNodeIdx < diff.nodes.size()) {
            const auto& dn = diff.nodes[h.diffNodeIdx];
            gh.oldBytes = dn.oldBytes;
            gh.isFile = dn.isFile;
            gh.isSmallFilesAggregate = dn.isSmallFilesAggregate;
            gh.status = dn.status;
            gh.isNew = (dn.oldBytes == 0 && dn.newBytes > 0);
        } else {
            int64_t oldSigned = static_cast<int64_t>(h.newBytes) - h.deltaBytes;
            gh.oldBytes = oldSigned > 0 ? static_cast<uint64_t>(oldSigned) : 0;
            gh.status = shrink ? DiffStatus::Shrank : DiffStatus::Grew;
            gh.isNew = (gh.oldBytes == 0 && gh.newBytes > 0);
        }
        if (gh.oldBytes > 0 && !gh.isNew && gh.status != DiffStatus::Removed) {
            gh.growthPercent = (static_cast<double>(AbsInt64(gh.deltaBytes)) * 100.0) / static_cast<double>(gh.oldBytes);
        }
        gh.attribution = AttributeGrowthPath(gh.fullPath);
        if (shrink) rep.shrinkHotspots.push_back(std::move(gh));
        else rep.growthHotspots.push_back(std::move(gh));
    };
    for (const auto& h : diff.topGrowthHotspots) addSpot(h, false);
    for (const auto& h : diff.topShrinkHotspots) addSpot(h, true);

    std::map<AttributionSource, AttributionSummary> bySrc;
    auto acc = [&](const GrowthHotspot& gh) {
        auto& s = bySrc[gh.attribution.source];
        s.source = gh.attribution.source;
        s.label = gh.attribution.source == AttributionSource::PathOnly
                      ? std::wstring(sysclean::i18n::Display(AttributionSourceLabel(s.source)))
                      : gh.attribution.label;
        s.netDeltaBytes += gh.deltaBytes;
        if (gh.deltaBytes > 0) s.growthBytes += static_cast<uint64_t>(gh.deltaBytes);
        else if (gh.deltaBytes < 0) s.shrinkBytes += static_cast<uint64_t>(-gh.deltaBytes);
        s.hotspotCount += 1;
    };
    for (const auto& gh : rep.growthHotspots) acc(gh);
    for (const auto& gh : rep.shrinkHotspots) acc(gh);
    for (auto& kv : bySrc) rep.attributionTotals.push_back(std::move(kv.second));
    std::sort(rep.attributionTotals.begin(), rep.attributionTotals.end(),
              [](const AttributionSummary& a, const AttributionSummary& b) {
                  return AbsInt64(a.netDeltaBytes) > AbsInt64(b.netDeltaBytes);
              });
    return rep;
}

inline GrowthThresholds MakeThresholds(uint32_t absMiB, uint32_t relMiB, double relPct, bool incAdded) {
    GrowthThresholds t;
    t.absoluteBytes = static_cast<uint64_t>(absMiB) * kVisualMiB;
    t.relativeMinBytes = static_cast<uint64_t>(relMiB) * kVisualMiB;
    t.relativePercent = relPct;
    t.includeAddedAsRelative = incAdded;
    return t;
}

inline std::wstring FormatThresholdSummary(uint32_t absMiB, uint32_t relMiB, double relPct, bool incAdded) {
    wchar_t pctBuf[32] = {};
    swprintf(pctBuf, 32, L"%.0f%%", relPct);
    return std::wstring(sysclean::i18n::Text(L"已应用：")) +
           L"|" + std::to_wstring(absMiB) + L" MiB | " +
           std::to_wstring(relMiB) + L" MiB & " + pctBuf + L" | " +
           sysclean::i18n::Text(incAdded ? L"计入新增项" : L"不计入新增项");
}

inline const wchar_t* GrowthFilterLabel(int f) {
    switch (f) {
        case 1: return sysclean::i18n::Text(L"增长热点");
        case 2: return sysclean::i18n::Text(L"缩减热点");
        case 3: return sysclean::i18n::Text(L"仅新增/移除");
        default: return sysclean::i18n::Text(L"全部异动");
    }
}

inline std::wstring FormatShortDate(uint64_t unixSec) {
    if (unixSec == 0) return L"—";
    return FormatUnixDate(unixSec);
}

inline std::wstring FormatDupFileTime(uint64_t unixSec) {
    if (unixSec == 0) return L"—";
    return FormatUnixTimestampShort(unixSec);
}

} // namespace space_ui
