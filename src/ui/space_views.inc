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

void MainWindow::DrawSpaceHeader(float w) {
    const float pad = DipWidth() < 1000.0f ? 16.0f : 24.0f;
    const bool dup = spaceSubMode_ == SpaceSubMode::DupHunter;
    const bool dupBusy = dupScanning_ || dupRecycling_;
    const wchar_t* ctaText = sysclean::i18n::Text(
        dup ? (dupRecycling_ ? L"取消回收" : (dupScanning_ ? L"取消重复扫描" : (dupMetadataOnly_ ? L"扫描元数据" : L"验证内容…")))
            : (spaceScanning_ ? L"取消快照扫描" : L"新建空间快照"));
    const float ctaW = std::clamp(space_ui::MeasureTextW(dwriteFactory_, fmtCenterBtn_, ctaText, 320.0f) + 30.0f,
                                  132.0f, std::max(148.0f, w * 0.36f));
    D2D1_RECT_F cta = D2D1::RectF(w - pad - ctaW, 22.0f, w - pad, 58.0f);
    const float textRight = cta.left - 14.0f;

    DrawTextLine(sysclean::i18n::Text(dup ? L"大文件与去重" : L"空间快照"),
                 D2D1::RectF(pad, 15.0f, textRight, 48.0f), fmtPage_, palette_.textPrimary);

    std::wstring sub = dup
                           ? sysclean::i18n::Text(L"按所选范围扫描大文件和同大小候选")
                           : sysclean::i18n::Text(L"选择根目录并创建快照，比较空间变化");
    if (dupRecycling_) {
        sub = sysclean::i18n::Text(L"正在将选中的重复文件移入回收站...");
    } else if (dupScanning_) {
        DupScanProgress progress;
        { std::lock_guard<std::mutex> lock(dupProgressMutex_); progress = dupProgress_; }
        sub = sysclean::i18n::Diagnostic(progress.stage) + L" · " + progress.currentPath;
    } else if (spaceScanning_) {
        SpaceScanProgress progress;
        { std::lock_guard<std::mutex> lock(spaceProgressMutex_); progress = spaceProgress_; }
        sub = sysclean::i18n::Text(L"已扫描 ") + FormatCount(static_cast<size_t>(progress.filesScanned)) +
              sysclean::i18n::Text(L" 文件 · ") + progress.currentDir;
    }
    DrawTextLine(sub, D2D1::RectF(pad, 49.0f, textRight, 72.0f), fmtCaption_, palette_.textSecondary);

    int idx = static_cast<int>(hits_.size());
    hits_.push_back({cta, dup ? (dupBusy ? HitKind::DupCancelScan : HitKind::DupStartScan)
                              : (spaceScanning_ ? HitKind::SpaceCancelSnapshot : HitKind::SpaceStartSnapshot),
                     -1, -1});
    DrawButton(cta, ctaText, true, dup ? dupBusy : spaceScanning_, hoveredHit_ == idx, fmtBadge_);
}

void MainWindow::DrawSpaceSidebar(float h) {
    (void)h;
    const float w = ContentWidth();
    const float pad = DipWidth() < 1000.0f ? 16.0f : 24.0f;
    const float innerR = w - pad;
    float y = kHeaderHeight + 8.0f;

    auto button = [&](D2D1_RECT_F r, HitKind kind, const wchar_t* label, bool active = false, int a = -1, bool disabled = false) {
        int i = static_cast<int>(hits_.size());
        if (!disabled) hits_.push_back({r, kind, a, -1});
        DrawButton(r, label, active, false, !disabled && hoveredHit_ == i, fmtBadge_, disabled);
    };
    auto btnW = [&](const std::wstring& s, float minW = 64.0f, float maxW = 280.0f) {
        return std::clamp(space_ui::MeasureTextW(dwriteFactory_, fmtBadge_, s, 360.0f) + 24.0f, minW, maxW);
    };

    // Row 1: target drive menu + browse folder button
    const std::wstring targetLbl = sysclean::i18n::Text(L"选择扫描目标");
    const std::wstring pickLbl = sysclean::i18n::Text(L"选择指定文件夹...");
    const float pickW = btnW(pickLbl, 130.0f, std::min(220.0f, (innerR - pad) * 0.45f));
    const float targetW = btnW(targetLbl, 120.0f, std::min(220.0f, innerR - pad - pickW - 8.0f));
    const bool dupBusy = dupScanning_ || dupRecycling_;
    const bool busy = spaceScanning_ || dupBusy;
    button(D2D1::RectF(pad, y, pad + targetW, y + 30.0f), HitKind::SpaceTargetMenu, targetLbl.c_str(), false, -1, busy);
    button(D2D1::RectF(innerR - pickW, y, innerR, y + 30.0f), HitKind::SpacePickFolder, pickLbl.c_str(), false, -1, busy);

    // Row 2: current root path (middle-ellipsized)
    y += 35.0f;
    std::wstring pathPrefix = sysclean::i18n::Text(L"当前: ");
    float prefixW = space_ui::MeasureTextW(dwriteFactory_, fmtCaption_, pathPrefix, 120.0f);
    std::wstring rightMeta;
    if (spaceSubMode_ == SpaceSubMode::SnapshotDiff) {
        if (diffTree_.hasBaseline && diffTree_.oldTimestampUnix > 0) {
            rightMeta = sysclean::i18n::Text(L"基线时间: ") + FormatUnixTimestampShort(diffTree_.oldTimestampUnix);
        } else if (!snapshots_.empty()) {
            rightMeta = sysclean::i18n::Text(L"仅一次快照，请建立基线");
        }
    } else {
        rightMeta = sysclean::i18n::Text(dupMetadataOnly_ ? L"只读预览 · 未验证内容" : L"内容校验（读取字节）");
    }
    float metaW = rightMeta.empty() ? 0.0f : std::min((innerR - pad) * 0.48f, space_ui::MeasureTextW(dwriteFactory_, fmtCaption_, rightMeta, 360.0f) + 8.0f);
    DrawTextLine(pathPrefix, D2D1::RectF(pad, y, pad + prefixW + 4.0f, y + 22.0f), fmtCaption_, palette_.textSecondary);
    DrawTextLine(spaceRootPath_, D2D1::RectF(pad + prefixW + 2.0f, y, innerR - metaW - (metaW > 0.0f ? 8.0f : 0.0f), y + 22.0f),
                 fmtMono_, palette_.textPrimary);
    if (!rightMeta.empty()) {
        DrawTextLine(rightMeta, D2D1::RectF(innerR - metaW, y, innerR, y + 22.0f),
                     fmtCaption_, (spaceSubMode_ == SpaceSubMode::DupHunter && dupMetadataOnly_) ? palette_.moderate : palette_.textMuted,
                     DWRITE_TEXT_ALIGNMENT_TRAILING);
    }

    // Row 3: context controls
    y += 27.0f;
    if (spaceSubMode_ == SpaceSubMode::SnapshotDiff) {
        // Right-aligned standalone window buttons (required by smoke checks in SnapshotDiff)
        const std::wstring mapWinLbl = sysclean::i18n::Text(L"矩形图") + std::wstring(L" ↗");
        const std::wstring grwWinLbl = sysclean::i18n::Text(L"异常增长") + std::wstring(L" ↗");
        const float mapWinW = btnW(mapWinLbl, 76.0f, 156.0f);
        const float grwWinW = btnW(grwWinLbl, 84.0f, 168.0f);
        const D2D1_RECT_F grwWinRect = D2D1::RectF(innerR - grwWinW, y, innerR, y + 30.0f);
        const D2D1_RECT_F mapWinRect = D2D1::RectF(grwWinRect.left - 6.0f - mapWinW, y, grwWinRect.left - 6.0f, y + 30.0f);
        button(mapWinRect, HitKind::OpenMap, mapWinLbl.c_str(), false, -1, spaceScanning_);
        button(grwWinRect, HitKind::OpenGrowth, grwWinLbl.c_str(), false, -1, spaceScanning_);

        const float leftLimit = mapWinRect.left - 10.0f;
        const bool hasSnaps = !snapshots_.empty();
        const std::wstring mgrLbl = sysclean::i18n::Text(L"管理快照");
        const float mgrW = hasSnaps ? btnW(mgrLbl, 78.0f, 150.0f) : 0.0f;

        std::wstring base = sysclean::i18n::Text(L"基准: ");
        base += (baselineSnapIndex_ >= 0 && static_cast<size_t>(baselineSnapIndex_) < snapshots_.size())
                    ? FormatUnixTimestampShort(snapshots_[baselineSnapIndex_].timestampUnix)
                    : sysclean::i18n::Text(L"暂无基准");
        const float maxBaseW = std::max(100.0f, leftLimit - pad - (hasSnaps ? (mgrW + 6.0f) : 0.0f));
        const float baseW = std::min(maxBaseW, btnW(base, 110.0f, 290.0f));
        button(D2D1::RectF(pad, y, pad + baseW, y + 30.0f), HitKind::SpaceNextBaseline, base.c_str(), false, -1, spaceScanning_ || !hasSnaps);
        if (hasSnaps && pad + baseW + 6.0f + mgrW <= leftLimit + 1.0f) {
            button(D2D1::RectF(pad + baseW + 6.0f, y, pad + baseW + 6.0f + mgrW, y + 30.0f),
                   HitKind::SpaceManageSnapshots, mgrLbl.c_str(), false, -1, spaceScanning_);
        }

        // Row 4: inline Snapshot Diff underline tabs
        y += 38.0f;
        auto viewTab = [&](float& tx, const wchar_t* text, int mode) {
            float tw = std::clamp(space_ui::MeasureTextW(dwriteFactory_, fmtBadge_, text, 200.0f) + 22.0f, 74.0f, 180.0f);
            D2D1_RECT_F rect = D2D1::RectF(tx, y, tx + tw, y + 30.0f);
            int hi = static_cast<int>(hits_.size());
            hits_.push_back({rect, HitKind::SpaceViewTab, mode, -1});
            DrawTab(rect, text, spaceViewMode_ == mode, hoveredHit_ == hi);
            tx += tw + 6.0f;
        };
        float tx = pad;
        viewTab(tx, sysclean::i18n::Text(L"明细列表"), 0);
        viewTab(tx, sysclean::i18n::Text(L"矩形图"), 1);
        viewTab(tx, sysclean::i18n::Text(L"异常增长"), 2);

        if (tx + 120.0f < innerR && !snapshots_.empty()) {
            std::wstring snapInfo = sysclean::i18n::Text(L"快照列表") + std::wstring(L": ") + std::to_wstring(snapshots_.size());
            DrawTextLine(snapInfo, D2D1::RectF(tx + 8.0f, y, innerR, y + 30.0f), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
        }
    } else {
        // DupHunter Row 3: min size buttons + scan mode toggle
        const wchar_t* labels[] = {L"1 MB", L"10 MB", L"50 MB", L"100 MB"};
        const uint64_t vals[] = {1048576ULL, 10485760ULL, 52428800ULL, 104857600ULL};
        float sx = pad;
        for (int i = 0; i < 4; ++i) {
            float bw = btnW(labels[i], 58.0f, 78.0f);
            button(D2D1::RectF(sx, y, sx + bw, y + 30.0f), HitKind::DupSetMinSize, labels[i], dupMinSizeBytes_ == vals[i], i, dupBusy);
            sx += bw + 6.0f;
        }
        const std::wstring modeLbl = sysclean::i18n::Text(dupMetadataOnly_ ? L"仅元数据（默认）" : L"内容校验（读取字节）");
        const float maxModeW = std::max(120.0f, innerR - sx - 6.0f);
        const float modeW = std::min(maxModeW, btnW(modeLbl, 148.0f, 260.0f));
        button(D2D1::RectF(sx + 6.0f, y, sx + 6.0f + modeW, y + 30.0f), HitKind::DupToggleMode, modeLbl.c_str(), !dupMetadataOnly_, -1, dupBusy);

        // Row 4: Large files vs Same-size candidates underline tabs
        y += 38.0f;
        std::wstring largeTab = sysclean::i18n::Text(L"大文件");
        if (!dupReport_.topLargeFiles.empty()) largeTab += L" (" + FormatCount(dupReport_.topLargeFiles.size()) + L")";
        std::wstring candTab = sysclean::i18n::Text(L"同大小候选");
        if (!dupReport_.duplicateGroups.empty()) candTab += L" (" + FormatCount(dupReport_.duplicateGroups.size()) + L")";

        auto dupTab = [&](float& tx, const std::wstring& text, bool active, int index) {
            float tw = std::clamp(space_ui::MeasureTextW(dwriteFactory_, fmtBadge_, text, 260.0f) + 24.0f, 88.0f, 240.0f);
            D2D1_RECT_F rect = D2D1::RectF(tx, y, tx + tw, y + 30.0f);
            int hi = static_cast<int>(hits_.size());
            hits_.push_back({rect, HitKind::DupViewTab, index, -1});
            DrawTab(rect, text.c_str(), active, hoveredHit_ == hi);
            tx += tw + 8.0f;
        };
        float tx = pad;
        dupTab(tx, largeTab, !dupViewCandidates_, 0);
        dupTab(tx, candTab, dupViewCandidates_, 1);
    }

    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(0.0f, kHeaderHeight + 149.5f), D2D1::Point2F(w, kHeaderHeight + 149.5f), brush_, 1.0f);
}

bool MainWindow::HandleSpaceViewClick(const HitRect& hit) {
    auto& cache = spaceCache_;
    switch (hit.kind) {
        case HitKind::DupViewTab:
            dupViewCandidates_ = hit.indexA != 0;
            dupScrollOffset_ = 0.0f;
            dupSelectedLargeIdx_ = -1;
            return true;
        case HitKind::SpaceSelectRow:
            spaceSelectedNode_ = hit.indexA;
            if (hit.indexA >= 0 && static_cast<size_t>(hit.indexA) < diffTree_.nodes.size()) {
                const auto& dn = diffTree_.nodes[hit.indexA];
                cache.selectedPath = dn.isSmallFilesAggregate ? L"" : diffTree_.BuildFullPath(static_cast<uint32_t>(hit.indexA));
                cache.selectedIsFile = dn.isFile;
                cache.selectedIsValid = !dn.isSmallFilesAggregate && space_ui::IsValidExistingPath(cache.selectedPath);
            }
            return true;
        case HitKind::SpaceViewTab:
            spaceViewMode_ = std::clamp(hit.indexA, 0, 2);
            cache.selectedPath.clear();
            cache.selectedIsValid = false;
            spaceSelectedNode_ = spaceGrowthSelectedIdx_ = -1;
            spaceScrollOffset_ = 0.0f;
            spaceSelectedMapIdx_ = -1;
            return true;
        case HitKind::SpaceToggleTreemapDiff:
            spaceTreemapDiff_ = !spaceTreemapDiff_;
            return true;
        case HitKind::SpaceDetailTab:
            spaceDetailLarge_ = (hit.indexA != 0);
            spaceScrollOffset_ = 0.0f;
            return true;
        case HitKind::SpaceTreemapItem:
            spaceSelectedMapIdx_ = hit.indexA;
            if (hit.indexA >= 0 && static_cast<size_t>(hit.indexA) < cache.treemap.items.size()) {
                const auto& it = cache.treemap.items[hit.indexA];
                spaceSelectedNode_ = (!it.isGrouped && it.nodeIdx != kInvalidNode) ? static_cast<int>(it.nodeIdx) : -1;
                cache.selectedPath = it.isGrouped ? L"" : it.fullPath;
                cache.selectedIsFile = (it.kind == VisualItemKind::File);
                cache.selectedIsValid = !it.isGrouped && space_ui::IsValidExistingPath(it.fullPath);
            }
            return true;
        case HitKind::SpaceOpenSelectedDir: {
            std::wstring p = cache.selectedPath;
            bool isFile = cache.selectedIsFile;
            if (p.empty() && spaceSelectedNode_ >= 0 && static_cast<size_t>(spaceSelectedNode_) < diffTree_.nodes.size()) {
                const auto& dn = diffTree_.nodes[spaceSelectedNode_];
                if (!dn.isSmallFilesAggregate) {
                    p = diffTree_.BuildFullPath(static_cast<uint32_t>(spaceSelectedNode_));
                    isFile = dn.isFile;
                }
            }
            if (space_ui::IsValidExistingPath(p)) {
                OpenPathInExplorer(p, isFile);
            } else {
                spaceStatusText_ = sysclean::i18n::Text(L"路径不存在或为聚合项，无法打开目录。");
            }
            return true;
        }
        case HitKind::SpaceCopySelectedPath: {
            std::wstring p;
            if (hit.indexA >= 0 && static_cast<size_t>(hit.indexA) < cache.treemap.items.size()) {
                p = cache.treemap.items[hit.indexA].fullPath;
            }
            if (p.empty()) p = cache.selectedPath;
            if (p.empty() && spaceSelectedNode_ >= 0 && static_cast<size_t>(spaceSelectedNode_) < diffTree_.nodes.size()) {
                p = diffTree_.BuildFullPath(static_cast<uint32_t>(spaceSelectedNode_));
            }
            if (p.empty()) p = spaceRootPath_;
            if (space_ui::CopyTextToClipboard(hwnd_, p)) {
                spaceStatusText_ = sysclean::i18n::Text(L"已复制路径: ") + p;
            }
            return true;
        }
        case HitKind::SpaceSelectTopFile:
            if (hit.indexA >= 0 && static_cast<size_t>(hit.indexA) < cache.stats.topLargeFiles.size()) {
                const auto& lf = cache.stats.topLargeFiles[hit.indexA];
                cache.selectedPath = lf.fullPath;
                cache.selectedIsFile = true;
                cache.selectedIsValid = space_ui::IsValidExistingPath(lf.fullPath);
                spaceSelectedMapIdx_ = -1;
                spaceSelectedNode_ = -1;
                spaceStatusText_ = lf.name + L" · " + FormatBytes(lf.bytes) + L" · " + lf.fullPath;
            }
            return true;
        case HitKind::SpaceSplitRatioMenu: {
            std::vector<std::wstring> labels = {L"55% / 45%", L"64% / 36%", L"72% / 28%"};
            const int ratios[] = {55, 64, 72};
            int checked = (spaceSplitPct_ == 55) ? 0 : (spaceSplitPct_ == 72 ? 2 : 1);
            POINT pt{static_cast<LONG>(hit.rect.left * dpi_ / 96.0f), static_cast<LONG>(hit.rect.bottom * dpi_ / 96.0f)};
            ClientToScreen(hwnd_, &pt);
            int choice = Popup(labels, checked, pt);
            if (choice >= 1 && choice <= 3) spaceSplitPct_ = ratios[choice - 1];
            return true;
        }
        case HitKind::SpaceGrowthThrToggle:
            spaceGrowthThrOpen_ = !spaceGrowthThrOpen_;
            return true;
        case HitKind::SpaceGrowthThrPreset: {
            POINT pt{static_cast<LONG>(hit.rect.left * dpi_ / 96.0f), static_cast<LONG>(hit.rect.bottom * dpi_ / 96.0f)};
            ClientToScreen(hwnd_, &pt);
            if (hit.indexA == 0) {
                const uint32_t vals[] = {128, 256, 512, 1024, 2048, 4096};
                std::vector<std::wstring> labels;
                int checked = -1;
                for (size_t i = 0; i < 6; ++i) {
                    if (spaceGrowthThrAbsMiB_ == vals[i]) checked = static_cast<int>(i);
                    labels.push_back(std::to_wstring(vals[i]) + L" MiB");
                }
                int c = Popup(labels, checked, pt);
                if (c >= 1 && c <= 6) spaceGrowthThrAbsMiB_ = vals[c - 1];
            } else if (hit.indexA == 1) {
                const uint32_t vals[] = {32, 64, 128, 256, 512, 1024};
                std::vector<std::wstring> labels;
                int checked = -1;
                for (size_t i = 0; i < 6; ++i) {
                    if (spaceGrowthThrRelMiB_ == vals[i]) checked = static_cast<int>(i);
                    labels.push_back(std::to_wstring(vals[i]) + L" MiB");
                }
                int c = Popup(labels, checked, pt);
                if (c >= 1 && c <= 6) spaceGrowthThrRelMiB_ = vals[c - 1];
            } else if (hit.indexA == 2) {
                const double vals[] = {10.0, 20.0, 30.0, 50.0, 100.0, 200.0};
                std::vector<std::wstring> labels;
                int checked = -1;
                for (size_t i = 0; i < 6; ++i) {
                    if (std::fabs(spaceGrowthThrRelPct_ - vals[i]) < 0.01) checked = static_cast<int>(i);
                    wchar_t b[32] = {};
                    swprintf(b, 32, L"%.0f%%", vals[i]);
                    labels.push_back(b);
                }
                int c = Popup(labels, checked, pt);
                if (c >= 1 && c <= 6) spaceGrowthThrRelPct_ = vals[c - 1];
            }
            return true;
        }
        case HitKind::SpaceGrowthThrToggleAdded:
            spaceGrowthThrAdded_ = !spaceGrowthThrAdded_;
            return true;
        case HitKind::SpaceGrowthThrApply:
            spaceGrowthAppliedAbsMiB_ = spaceGrowthThrAbsMiB_;
            spaceGrowthAppliedRelMiB_ = spaceGrowthThrRelMiB_;
            spaceGrowthAppliedRelPct_ = spaceGrowthThrRelPct_;
            spaceGrowthAppliedAdded_ = spaceGrowthThrAdded_;
            spaceGrowthSelectedIdx_ = -1;
            spaceScrollOffset_ = 0.0f;
            spaceStatusText_ = space_ui::FormatThresholdSummary(spaceGrowthAppliedAbsMiB_, spaceGrowthAppliedRelMiB_,
                                                                spaceGrowthAppliedRelPct_, spaceGrowthAppliedAdded_);
            return true;
        case HitKind::SpaceGrowthThrReset:
            spaceGrowthThrAbsMiB_ = spaceGrowthAppliedAbsMiB_ = 1024;
            spaceGrowthThrRelMiB_ = spaceGrowthAppliedRelMiB_ = 256;
            spaceGrowthThrRelPct_ = spaceGrowthAppliedRelPct_ = 50.0;
            spaceGrowthThrAdded_ = spaceGrowthAppliedAdded_ = true;
            spaceGrowthSelectedIdx_ = -1;
            spaceScrollOffset_ = 0.0f;
            spaceStatusText_ = space_ui::FormatThresholdSummary(spaceGrowthAppliedAbsMiB_, spaceGrowthAppliedRelMiB_,
                                                                spaceGrowthAppliedRelPct_, spaceGrowthAppliedAdded_);
            return true;
        case HitKind::SpaceGrowthFilterMenu: {
            std::vector<std::wstring> labels = {
                sysclean::i18n::Text(L"全部异动"),
                sysclean::i18n::Text(L"增长热点"),
                sysclean::i18n::Text(L"缩减热点"),
                sysclean::i18n::Text(L"仅新增/移除")
            };
            POINT pt{static_cast<LONG>(hit.rect.left * dpi_ / 96.0f), static_cast<LONG>(hit.rect.bottom * dpi_ / 96.0f)};
            ClientToScreen(hwnd_, &pt);
            int c = Popup(labels, spaceGrowthFilter_, pt);
            if (c >= 1 && c <= 4) {
                spaceGrowthFilter_ = c - 1;
                spaceGrowthSelectedIdx_ = -1;
                spaceScrollOffset_ = 0.0f;
            }
            return true;
        }
        case HitKind::SpaceGrowthSourceSelect:
            spaceGrowthSource_ = (spaceGrowthSource_ == hit.indexA) ? -1 : hit.indexA;
            spaceGrowthSelectedIdx_ = -1;
            spaceScrollOffset_ = 0.0f;
            return true;
        case HitKind::SpaceGrowthClearSource:
            spaceGrowthSource_ = -1;
            spaceGrowthSelectedIdx_ = -1;
            return true;
        case HitKind::SpaceGrowthRowSelect:
            spaceGrowthSelectedIdx_ = hit.indexA;
            if (hit.indexA >= 0 && static_cast<size_t>(hit.indexA) < cache.filteredHotspots.size()) {
                const auto& gh = cache.filteredHotspots[hit.indexA];
                cache.selectedPath = gh.fullPath;
                cache.selectedIsFile = gh.isFile;
                cache.selectedIsValid = !gh.isSmallFilesAggregate && space_ui::IsValidExistingPath(gh.fullPath);
                spaceSelectedNode_ = (gh.diffNodeIdx != kInvalidNode && gh.diffNodeIdx < diffTree_.nodes.size())
                                         ? static_cast<int>(gh.diffNodeIdx) : -1;
            }
            return true;
        case HitKind::SpaceDupSelectLarge:
            dupSelectedLargeIdx_ = hit.indexA;
            return true;
        case HitKind::SpaceDupOpenPath: {
            std::wstring path;
            if (hit.indexA == -1 && hit.indexB >= 0 && static_cast<size_t>(hit.indexB) < dupReport_.topLargeFiles.size()) {
                path = dupReport_.topLargeFiles[hit.indexB].path;
            } else if (hit.indexA >= 0 && static_cast<size_t>(hit.indexA) < dupReport_.duplicateGroups.size()) {
                const auto& g = dupReport_.duplicateGroups[hit.indexA];
                if (hit.indexB >= 0 && static_cast<size_t>(hit.indexB) < g.files.size()) {
                    path = g.files[hit.indexB].path;
                }
            }
            if (space_ui::IsValidExistingPath(path)) OpenPathInExplorer(path, true);
            else spaceStatusText_ = sysclean::i18n::Text(L"路径不存在或为聚合项，无法打开目录。");
            return true;
        }
        case HitKind::SpaceDupCopyPath: {
            std::wstring path;
            if (hit.indexA == -1 && hit.indexB >= 0 && static_cast<size_t>(hit.indexB) < dupReport_.topLargeFiles.size()) {
                path = dupReport_.topLargeFiles[hit.indexB].path;
            } else if (hit.indexA >= 0 && static_cast<size_t>(hit.indexA) < dupReport_.duplicateGroups.size()) {
                const auto& g = dupReport_.duplicateGroups[hit.indexA];
                if (hit.indexB >= 0 && static_cast<size_t>(hit.indexB) < g.files.size()) {
                    path = g.files[hit.indexB].path;
                }
            }
            if (!path.empty() && space_ui::CopyTextToClipboard(hwnd_, path)) {
                spaceStatusText_ = sysclean::i18n::Text(L"已复制路径: ") + path;
            }
            return true;
        }
        case HitKind::SpaceDupClearSelection:
            if (!dupScanning_ && !dupRecycling_) {
                for (auto& g : dupReport_.duplicateGroups) {
                    for (auto& f : g.files) f.selected = false;
                }
            }
            return true;
        case HitKind::SpaceTargetMenu: {
            if (spaceScanning_ || dupScanning_ || dupRecycling_) return true;
            std::vector<std::wstring> labels;
            int checked = -1;
            for (const auto& drive : fixedDrives_) {
                if (EqualsI(NormalizeSnapshotRootPath(spaceRootPath_), NormalizeSnapshotRootPath(drive)))
                    checked = static_cast<int>(labels.size());
                labels.push_back(drive);
            }
            if (spaceSubMode_ == SpaceSubMode::SnapshotDiff) {
                for (const auto& distro : wslDistroNames_) {
                    if (EqualsI(NormalizeSnapshotRootPath(spaceRootPath_), L"WSL://" + distro + L"/"))
                        checked = static_cast<int>(labels.size());
                    labels.push_back(L"WSL: " + distro);
                }
            }
            if (labels.empty()) return true;
            POINT point{static_cast<LONG>(hit.rect.left * dpi_ / 96.0f), static_cast<LONG>(hit.rect.bottom * dpi_ / 96.0f)};
            ClientToScreen(hwnd_, &point);
            int choice = Popup(labels, checked, point);
            if (choice > 0 && static_cast<size_t>(choice) <= fixedDrives_.size())
                HandleHitClick({{}, HitKind::SpaceSelectDrive, choice - 1, -1});
            else if (choice > static_cast<int>(fixedDrives_.size()) && static_cast<size_t>(choice) <= labels.size())
                HandleHitClick({{}, HitKind::SpaceSelectWslDrive, choice - 1 - static_cast<int>(fixedDrives_.size()), -1});
            return true;
        }
        case HitKind::SpaceNextBaseline:
        case HitKind::SpaceManageSnapshots: {
            if (spaceScanning_ || snapshots_.empty()) return true;
            const bool manage = hit.kind == HitKind::SpaceManageSnapshots;
            std::vector<std::wstring> labels;
            size_t first = manage ? 0 : 1;
            for (size_t i = first; i < snapshots_.size(); ++i) {
                labels.push_back(FormatUnixTimestampShort(snapshots_[i].timestampUnix) + L" · " +
                                 FormatBytes(snapshots_[i].rootTotalBytes) +
                                 (i == 0 ? sysclean::i18n::Text(L" · 当前") : L""));
            }
            if (labels.empty()) return true;
            POINT point{static_cast<LONG>(hit.rect.left * dpi_ / 96.0f), static_cast<LONG>(hit.rect.bottom * dpi_ / 96.0f)};
            ClientToScreen(hwnd_, &point);
            int choice = Popup(labels, manage ? -1 : baselineSnapIndex_ - 1, point);
            if (choice <= 0 || static_cast<size_t>(choice) > labels.size()) return true;
            int index = static_cast<int>(first) + choice - 1;
            if (!manage) {
                HandleHitClick({{}, HitKind::SpaceSelectSnapshot, index, -1});
            } else {
                std::wstring msg = std::wstring(sysclean::i18n::Text(L"删除此快照记录？此操作不会删除扫描目录中的文件。")) +
                                   L"\n\n" + labels[choice - 1];
                if (sysclean::i18n::LocalizedMessageBox(hwnd_, msg.c_str(), sysclean::i18n::Text(L"管理快照"),
                                                        MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) == IDYES) {
                    if (DeleteFileW(ToLongPath(snapshots_[index].filePath).c_str())) {
                        currentSnap_ = {}; baseSnap_ = {}; diffTree_ = {};
                        baselineSnapIndex_ = -1; spaceSelectedNode_ = -1; spaceSelectedMapIdx_ = -1;
                        RefreshSnapshotList();
                        RecomputeSpaceDiff();
                    } else {
                        sysclean::i18n::LocalizedMessageBox(hwnd_, sysclean::i18n::Text(L"删除快照失败。"),
                                                            sysclean::i18n::Text(L"管理快照"), MB_OK | MB_ICONERROR);
                    }
                }
            }
            return true;
        }
        default:
            return false;
    }
}

bool MainWindow::HandleSpaceViewDoubleClick(const HitRect& hit) {
    auto& cache = spaceCache_;
    if (hit.kind == HitKind::SpaceSelectRow) {
        if (hit.indexA >= 0 && static_cast<size_t>(hit.indexA) < diffTree_.nodes.size()) {
            const auto& node = diffTree_.nodes[hit.indexA];
            if (!node.isFile && !node.isSmallFilesAggregate) {
                currentDiffNode_ = static_cast<uint32_t>(hit.indexA);
                spaceSelectedNode_ = -1;
                spaceSelectedMapIdx_ = -1;
                spaceScrollOffset_ = 0.0f;
            }
        }
        return true;
    }
    if (hit.kind == HitKind::SpaceTreemapItem) {
        if (hit.indexA >= 0 && static_cast<size_t>(hit.indexA) < cache.treemap.items.size()) {
            const auto& it = cache.treemap.items[hit.indexA];
            if (it.navigable && !it.isGrouped && it.nodeIdx != kInvalidNode && it.nodeIdx < diffTree_.nodes.size()) {
                currentDiffNode_ = it.nodeIdx;
                spaceSelectedNode_ = -1;
                spaceSelectedMapIdx_ = -1;
                spaceScrollOffset_ = 0.0f;
                return true;
            }
        }
        return false;
    }
    if (hit.kind == HitKind::SpaceGrowthRowSelect) {
        if (hit.indexA >= 0 && static_cast<size_t>(hit.indexA) < cache.filteredHotspots.size()) {
            const auto& gh = cache.filteredHotspots[hit.indexA];
            if (gh.diffNodeIdx != kInvalidNode && gh.diffNodeIdx < diffTree_.nodes.size()) {
                const auto& dn = diffTree_.nodes[gh.diffNodeIdx];
                currentDiffNode_ = (dn.isFile || dn.isSmallFilesAggregate)
                                       ? (dn.parentIdx != kInvalidNode ? dn.parentIdx : 0)
                                       : gh.diffNodeIdx;
                spaceViewMode_ = 0;
                spaceSelectedNode_ = static_cast<int>(gh.diffNodeIdx);
                spaceScrollOffset_ = 0.0f;
                return true;
            }
        }
        return false;
    }
    return false;
}

void MainWindow::DrawSpaceInspector(float w, float h) {
    const float padX = DipWidth() < 1000.0f ? 16.0f : 20.0f;
    const float left = 0.0f;
    const float top = kHeaderHeight + 150.0f;
    const float bottom = h - kStatusBarHeight;
    auto& cache = spaceCache_;

    auto measureBtn = [&](const std::wstring& s, float minW = 58.0f, float maxW = 190.0f) {
        return std::clamp(space_ui::MeasureTextW(dwriteFactory_, fmtBadge_, s, 260.0f) + 20.0f, minW, maxW);
    };

    // Toolbar: Up + Breadcrumbs + mode-specific right actions
    D2D1_RECT_F tb = D2D1::RectF(left, top, w, top + kToolbarHeight);
    brush_->SetColor(palette_.windowBg.ToD2D());
    rt_->FillRectangle(tb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(left, tb.bottom), D2D1::Point2F(w, tb.bottom), brush_, 1.0f);

    const std::wstring upLbl = sysclean::i18n::Text(L"← 上级");
    const float upW = measureBtn(upLbl, 62.0f, 110.0f);
    D2D1_RECT_F upBtn = D2D1::RectF(left + padX, tb.top + 11.0f, left + padX + upW, tb.bottom - 11.0f);
    const bool canUp = (!diffTree_.nodes.empty() && currentDiffNode_ != 0 && spaceViewMode_ != 2);
    int upIdx = static_cast<int>(hits_.size());
    if (canUp) hits_.push_back({upBtn, HitKind::SpaceUpDir, -1, -1});
    DrawButton(upBtn, upLbl.c_str(), false, false, canUp && hoveredHit_ == upIdx, fmtBadge_, !canUp);

    // Right-aligned toolbar actions
    float rightX = w - padX;
    auto pushRightBtn = [&](const std::wstring& label, HitKind kind, bool active, bool disabled = false, int argA = -1, float minW = 58.0f) {
        float bw = measureBtn(label, minW, 180.0f);
        D2D1_RECT_F r = D2D1::RectF(rightX - bw, tb.top + 11.0f, rightX, tb.bottom - 11.0f);
        int hi = static_cast<int>(hits_.size());
        if (!disabled) hits_.push_back({r, kind, argA, -1});
        DrawButton(r, label.c_str(), active, false, !disabled && hoveredHit_ == hi, fmtBadge_, disabled);
        rightX = r.left - 6.0f;
        return r;
    };

    if (spaceViewMode_ == 0) {
        pushRightBtn(sysclean::i18n::Text(L"当前大小"), HitKind::SpaceSortSize, spaceSort_ == SpaceSort::SizeDesc, diffTree_.nodes.empty());
        pushRightBtn(sysclean::i18n::Text(L"▼ 减少最多"), HitKind::SpaceSortShrink, spaceSort_ == SpaceSort::ShrinkAsc, diffTree_.nodes.empty());
        pushRightBtn(sysclean::i18n::Text(L"▲ 增长最快"), HitKind::SpaceSortGrowth, spaceSort_ == SpaceSort::GrowthDesc, diffTree_.nodes.empty());
    } else if (spaceViewMode_ == 1) {
        const bool canOpen = cache.selectedIsValid;
        pushRightBtn(sysclean::i18n::Text(L"打开所在目录"), HitKind::SpaceOpenSelectedDir, false, !canOpen, -1, 86.0f);
        if (w >= 1080.0f) {
            std::wstring spLbl = std::wstring(sysclean::i18n::Text(L"分栏比例")) + L" " + std::to_wstring(spaceSplitPct_) + L"%";
            pushRightBtn(spLbl, HitKind::SpaceSplitRatioMenu, false, false, -1, 88.0f);
        }
        pushRightBtn(sysclean::i18n::Text(L"差异着色"), HitKind::SpaceToggleTreemapDiff, spaceTreemapDiff_, !diffTree_.hasBaseline);
    } else {
        if (spaceGrowthSource_ >= 0) {
            pushRightBtn(sysclean::i18n::Text(L"清除来源筛选"), HitKind::SpaceGrowthClearSource, false, false, -1, 90.0f);
        }
        std::wstring filtLbl = std::wstring(sysclean::i18n::Text(L"筛选: ")) + space_ui::GrowthFilterLabel(spaceGrowthFilter_);
        pushRightBtn(filtLbl, HitKind::SpaceGrowthFilterMenu, spaceGrowthFilter_ != 0, !diffTree_.hasBaseline, -1, 88.0f);
        pushRightBtn(sysclean::i18n::Text(L"高级阈值"), HitKind::SpaceGrowthThrToggle, spaceGrowthThrOpen_, !diffTree_.hasBaseline, -1, 84.0f);
    }

    // Breadcrumbs (hidden in Growth mode, replaced by current baseline title)
    float bx = upBtn.right + 10.0f;
    float breadLimit = rightX - 8.0f;
    if (spaceViewMode_ == 2) {
        std::wstring gTitle = sysclean::i18n::Text(L"异常增长");
        if (diffTree_.hasBaseline && diffTree_.oldTimestampUnix > 0 && diffTree_.newTimestampUnix > 0) {
            gTitle += L" · " + space_ui::FormatShortDate(diffTree_.oldTimestampUnix) + L" → " +
                      space_ui::FormatShortDate(diffTree_.newTimestampUnix);
        }
        DrawTextLine(gTitle, D2D1::RectF(bx, tb.top, breadLimit, tb.bottom), fmtBodyBold_, palette_.textPrimary);
    } else if (!diffTree_.nodes.empty() && bx < breadLimit) {
        auto chain = diffTree_.BuildBreadcrumbChain(currentDiffNode_);
        for (size_t i = 0; i < chain.size(); ++i) {
            uint32_t nodeIdx = chain[i];
            std::wstring label = (i == 0) ? diffTree_.rootPath : diffTree_.nodes[nodeIdx].name;
            float estW = std::min(150.0f, std::max(32.0f, space_ui::MeasureTextW(dwriteFactory_, fmtCaption_, label, 180.0f) + 14.0f));
            if (bx + estW > breadLimit) {
                DrawTextLine(L"…", D2D1::RectF(bx, tb.top, breadLimit, tb.bottom), fmtCaption_, palette_.textMuted);
                break;
            }
            D2D1_RECT_F seg = D2D1::RectF(bx, tb.top + 12.0f, bx + estW, tb.bottom - 12.0f);
            int bIdx = static_cast<int>(hits_.size());
            hits_.push_back({seg, HitKind::SpaceBreadcrumb, static_cast<int>(nodeIdx), -1});
            if (hoveredHit_ == bIdx) FillRounded(seg, 5.0f, palette_.cardHoverBg);
            DrawTextLine(label, seg, i + 1 == chain.size() ? fmtBodyBold_ : fmtCaption_,
                         i + 1 == chain.size() ? palette_.accent : palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_CENTER);
            bx = seg.right;
            if (i + 1 < chain.size() && bx + 14.0f < breadLimit) {
                DrawTextLine(L"›", D2D1::RectF(bx, tb.top, bx + 12.0f, tb.bottom), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
                bx += 12.0f;
            }
        }
    }

    D2D1_RECT_F view = D2D1::RectF(left, tb.bottom, w, bottom);
    rt_->PushAxisAlignedClip(view, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    if (spaceScanning_) {
        SpaceScanProgress progress;
        { std::lock_guard<std::mutex> lock(spaceProgressMutex_); progress = spaceProgress_; }
        D2D1_RECT_F card = D2D1::RectF(view.left + padX, view.top + 20.0f, view.right - padX, view.top + 146.0f);
        FillRounded(card, 8.0f, palette_.cardBg);
        StrokeRounded(card, 8.0f, palette_.border, 1.0f);
        DrawTextLine(sysclean::i18n::Text(L"正在扫描空间快照…"), D2D1::RectF(card.left + 18.0f, card.top + 16.0f, card.right - 18.0f, card.top + 44.0f), fmtTitle_, palette_.textPrimary);
        D2D1_RECT_F track = D2D1::RectF(card.left + 18.0f, card.top + 54.0f, card.right - 18.0f, card.top + 62.0f);
        FillRounded(track, 4.0f, palette_.trackBg);
        float tw = track.right - track.left;
        float barW = std::max(60.0f, tw * 0.28f);
        float offset = std::fmod(animPhase_ * 140.0f, std::max(40.0f, tw - barW));
        FillRounded(D2D1::RectF(track.left + offset, track.top, track.left + offset + barW, track.bottom), 4.0f, palette_.accent);
        std::wstring stats = sysclean::i18n::Text(L"已扫描 ") + FormatCount(static_cast<size_t>(progress.filesScanned)) +
                             sysclean::i18n::Text(L" 文件 · ") + FormatCount(static_cast<size_t>(progress.dirsScanned)) +
                             sysclean::i18n::Text(L" 目录 · ") + FormatBytes(progress.bytesScanned);
        DrawTextLine(stats, D2D1::RectF(card.left + 18.0f, card.top + 74.0f, card.right - 18.0f, card.top + 96.0f), fmtBody_, palette_.textSecondary);
        DrawTextLine(progress.currentDir, D2D1::RectF(card.left + 18.0f, card.top + 100.0f, card.right - 18.0f, card.top + 124.0f), fmtMono_, palette_.textMuted);
        spaceContentHeight_ = 0.0f;
        rt_->PopAxisAlignedClip();
        return;
    }

    if (diffTree_.nodes.empty()) {
        float cx = (view.left + view.right) * 0.5f;
        float cy = (view.top + view.bottom) * 0.5f - 20.0f;
        DrawTextLine(sysclean::i18n::Text(L"建立首次磁盘空间快照"),
                     D2D1::RectF(view.left + 32.0f, cy - 48.0f, view.right - 32.0f, cy - 18.0f),
                     fmtTitle_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_CENTER);
        DrawTextLine(sysclean::i18n::Text(L"将高速多线程扫描目标目录的完整层级与 >=8MB 大文件，供日后一键比对增减根因"),
                     D2D1::RectF(view.left + 32.0f, cy - 14.0f, view.right - 32.0f, cy + 10.0f),
                     fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
        std::wstring btnLbl = sysclean::i18n::Text(L"立即新建空间快照");
        float bw = std::clamp(space_ui::MeasureTextW(dwriteFactory_, fmtCenterBtn_, btnLbl, 300.0f) + 36.0f, 180.0f, 280.0f);
        D2D1_RECT_F btn = D2D1::RectF(cx - bw * 0.5f, cy + 22.0f, cx + bw * 0.5f, cy + 62.0f);
        int bIdx = static_cast<int>(hits_.size());
        hits_.push_back({btn, HitKind::SpaceStartSnapshot, -1, -1});
        DrawButton(btn, btnLbl.c_str(), true, false, hoveredHit_ == bIdx, fmtCenterBtn_);
        spaceContentHeight_ = 0.0f;
        rt_->PopAxisAlignedClip();
        return;
    }

    const float viewW = w - padX * 2.0f - 8.0f;
    const float startY = view.top + 12.0f;
    float y = startY - spaceScrollOffset_;

    // =========================================================================
    // MODE 1: INLINE TREEMAP (Section 04)
    // =========================================================================
    if (spaceViewMode_ == 1) {
        const bool wideSplit = (w >= 1080.0f);
        const float gap = 14.0f;
        float mapW = wideSplit ? std::floor((viewW - gap) * (static_cast<float>(spaceSplitPct_) / 100.0f)) : viewW;
        if (wideSplit) {
            float minRight = 360.0f;
            if (viewW - gap - mapW < minRight) mapW = std::max(320.0f, viewW - gap - minRight);
        }
        const float mapX = left + padX;
        const float detailX = wideSplit ? (mapX + mapW + gap) : mapX;
        const float detailW = wideSplit ? (viewW - mapW - gap) : viewW;

        const float mapHeaderH = 38.0f;
        const float infoBarH = 54.0f;
        const float mapCanvasH = wideSplit
                                     ? std::max(280.0f, (view.bottom - startY) - mapHeaderH - infoBarH - 18.0f)
                                     : std::clamp((view.bottom - startY) * 0.52f, 220.0f, 360.0f);

        // Header strip above treemap
        D2D1_RECT_F mHdr = D2D1::RectF(mapX, y, mapX + mapW, y + mapHeaderH);
        FillRounded(mHdr, 8.0f, palette_.cardBg);
        StrokeRounded(mHdr, 8.0f, palette_.border, 1.0f);
        const auto& curNode = diffTree_.nodes[currentDiffNode_];
        std::wstring mTitle = (diffTree_.newTimestampUnix > 0 ? FormatUnixTimestampShort(diffTree_.newTimestampUnix) + L" · " : L"") +
                              FormatBytes(curNode.newBytes);
        DrawTextLine(mTitle, D2D1::RectF(mHdr.left + 12.0f, mHdr.top, mHdr.left + 210.0f, mHdr.bottom), fmtBodyBold_, palette_.textPrimary);

        // Legend (right side of treemap header)
        float lx = mHdr.right - 10.0f;
        auto drawLegend = [&](const wchar_t* label, const Color& col) {
            float tw = space_ui::MeasureTextW(dwriteFactory_, fmtCaption_, label, 120.0f);
            float itemW = tw + 16.0f;
            if (lx - itemW < mHdr.left + 200.0f) return;
            DrawTextLine(label, D2D1::RectF(lx - tw, mHdr.top, lx, mHdr.bottom), fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
            FillRounded(D2D1::RectF(lx - tw - 12.0f, mHdr.top + 14.0f, lx - tw - 4.0f, mHdr.top + 22.0f), 2.0f, col);
            lx -= itemW + 8.0f;
        };
        if (spaceTreemapDiff_ && diffTree_.hasBaseline) {
            drawLegend(sysclean::i18n::Text(L"缩减"), palette_.safe);
            drawLegend(sysclean::i18n::Text(L"新增"), palette_.moderate);
            drawLegend(sysclean::i18n::Text(L"增长"), palette_.deep);
        } else {
            drawLegend(sysclean::i18n::Text(L"小文件聚合"), Hex(palette_.isDark ? 0x455166 : 0x64748B));
            drawLegend(sysclean::i18n::Text(L"目录"), Hex(palette_.isDark ? 0x2B5B9E : 0x3B82F6));
        }

        // Compute / cache squarified treemap
        D2D1_RECT_F canvasRect = D2D1::RectF(mapX, mHdr.bottom + 6.0f, mapX + mapW, mHdr.bottom + 6.0f + mapCanvasH);
        FillRounded(canvasRect, 8.0f, palette_.headerBg);
        StrokeRounded(canvasRect, 8.0f, palette_.border, 1.0f);

        std::wstring mapKey = diffTree_.rootPath + L"|" + std::to_wstring(diffTree_.oldTimestampUnix) + L"|" +
                              std::to_wstring(diffTree_.newTimestampUnix) + L"|" + std::to_wstring(diffTree_.nodes.size()) + L"|" +
                              std::to_wstring(currentDiffNode_) + L"|" + std::to_wstring(static_cast<int>(mapW)) + L"|" +
                              std::to_wstring(static_cast<int>(mapCanvasH)) + L"|" + (spaceTreemapDiff_ ? L"1" : L"0");
        if (cache.mapKey != mapKey) {
            TreemapOptions opts;
            opts.width = std::max(40.0f, mapW - 8.0f);
            opts.height = std::max(40.0f, mapCanvasH - 8.0f);
            opts.maxRectangles = 48;
            opts.minRectAreaPx = 140.0f;
            cache.treemap = BuildTreemapLayout(diffTree_, currentDiffNode_, opts);
            cache.mapKey = mapKey;
        }

        int hoveredMapIdx = -1;
        for (size_t i = 0; i < cache.treemap.items.size(); ++i) {
            const auto& it = cache.treemap.items[i];
            if (!it.rect.IsValid()) continue;
            D2D1_RECT_F r = D2D1::RectF(canvasRect.left + 4.0f + it.rect.x + 1.0f,
                                        canvasRect.top + 4.0f + it.rect.y + 1.0f,
                                        canvasRect.left + 4.0f + it.rect.x + it.rect.w - 1.0f,
                                        canvasRect.top + 4.0f + it.rect.y + it.rect.h - 1.0f);
            if (r.right <= r.left + 1.0f || r.bottom <= r.top + 1.0f) continue;

            int hi = PushClippedHit(r, view, HitKind::SpaceTreemapItem, static_cast<int>(i), -1);
            const bool isHov = (hi >= 0 && hoveredHit_ == hi);
            const bool isSel = (spaceSelectedMapIdx_ == static_cast<int>(i));
            if (isHov) hoveredMapIdx = static_cast<int>(i);

            Color fill = space_ui::TreemapFill(it, spaceTreemapDiff_ && diffTree_.hasBaseline, palette_.isDark);
            FillRounded(r, 3.0f, fill);
            if (isSel || isHov) {
                StrokeRounded(r, 3.0f, isSel ? palette_.accent : palette_.textPrimary, isSel ? 2.2f : 1.4f);
            } else {
                StrokeRounded(r, 3.0f, palette_.windowBg, 0.8f);
            }

            float rw = r.right - r.left;
            float rh = r.bottom - r.top;
            if (rw >= 62.0f && rh >= 24.0f) {
                const bool lightBg = space_ui::IsLightFill(fill);
                Color fg = lightBg ? Hex(0x0F172A) : Hex(0xF8FAFC);
                Color metaFg = lightBg ? Hex(0x1E293B, 0.90f) : Hex(0xE2E8F0, 0.90f);
                std::wstring lbl = it.label;
                if (spaceTreemapDiff_ && diffTree_.hasBaseline) {
                    lbl = std::wstring(space_ui::DiffStatusSym(it.diffStatus)) + L" " + lbl;
                }
                DrawTextLine(lbl, D2D1::RectF(r.left + 6.0f, r.top + 4.0f, r.right - 6.0f, r.top + 22.0f), fmtCaption_, fg);
                if (rh >= 42.0f) {
                    std::wstring meta = FormatBytes(it.bytes) + L" · " + space_ui::FormatPercent1(it.shareRatio);
                    DrawTextLine(meta, D2D1::RectF(r.left + 6.0f, r.top + 22.0f, r.right - 6.0f, r.top + 40.0f), fmtCaption_, metaFg);
                }
            }
        }
        if (cache.treemap.items.empty()) {
            DrawTextLine(sysclean::i18n::Text(L"无子项可显示"), canvasRect, fmtBody_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
        }

        // Hover / Selected info bar below treemap (shows exact bytes & path even for tiny blocks)
        D2D1_RECT_F infoRect = D2D1::RectF(mapX, canvasRect.bottom + 6.0f, mapX + mapW, canvasRect.bottom + 6.0f + infoBarH);
        FillRounded(infoRect, 8.0f, palette_.cardBg);
        StrokeRounded(infoRect, 8.0f, palette_.border, 1.0f);

        int showIdx = (hoveredMapIdx >= 0) ? hoveredMapIdx : spaceSelectedMapIdx_;
        if (showIdx >= 0 && static_cast<size_t>(showIdx) < cache.treemap.items.size()) {
            const auto& it = cache.treemap.items[showIdx];
            std::wstring line1 = it.label + L" · " + FormatBytes(it.bytes) + L" (" + space_ui::FormatPercent1(it.shareRatio) +
                                 L") · " + sysclean::i18n::Text(L"字节精确值: ") + space_ui::FormatExactBytes(it.bytes);
            if (diffTree_.hasBaseline && it.deltaBytes != 0) {
                line1 += L" · " + std::wstring(space_ui::DiffStatusSym(it.diffStatus)) + L" " + FormatSignedBytes(it.deltaBytes);
            }
            const bool copyEnabled = !it.isGrouped && !it.fullPath.empty();
            float copyBtnW = copyEnabled ? measureBtn(sysclean::i18n::Text(L"复制路径"), 76.0f, 120.0f) : 0.0f;
            if (copyEnabled) {
                D2D1_RECT_F cp = D2D1::RectF(infoRect.right - 10.0f - copyBtnW, infoRect.top + 12.0f, infoRect.right - 10.0f, infoRect.bottom - 12.0f);
                int ci = PushClippedHit(cp, view, HitKind::SpaceCopySelectedPath, showIdx, -1);
                DrawButton(cp, sysclean::i18n::Text(L"复制路径"), false, false, ci >= 0 && hoveredHit_ == ci, fmtBadge_);
            }
            float textR = infoRect.right - (copyEnabled ? (copyBtnW + 20.0f) : 12.0f);
            DrawTextLine(line1, D2D1::RectF(infoRect.left + 12.0f, infoRect.top + 6.0f, textR, infoRect.top + 27.0f), fmtBodyBold_, palette_.textPrimary);
            std::wstring line2 = it.isGrouped
                                     ? std::wstring(sysclean::i18n::Text(L"按字节面积计算，极小项自动聚合")) + L" (" + std::to_wstring(it.groupedMemberCount) + L")"
                                     : it.fullPath;
            DrawTextLine(line2, D2D1::RectF(infoRect.left + 12.0f, infoRect.top + 28.0f, textR, infoRect.bottom - 6.0f),
                         it.isGrouped ? fmtCaption_ : fmtMono_, palette_.textSecondary);
        } else {
            DrawTextLine(sysclean::i18n::Text(L"点击图块选中，双击目录可下钻；仅有效路径可打开目录。"),
                         D2D1::RectF(infoRect.left + 12.0f, infoRect.top + 6.0f, infoRect.right - 12.0f, infoRect.top + 27.0f),
                         fmtCaption_, palette_.textSecondary);
            DrawTextLine(sysclean::i18n::Text(L"按字节面积计算，极小项自动聚合"),
                         D2D1::RectF(infoRect.left + 12.0f, infoRect.top + 28.0f, infoRect.right - 12.0f, infoRect.bottom - 6.0f),
                         fmtCaption_, palette_.textMuted);
        }

        // Right (or bottom) detail panel: shared Types / Top 100 tabs
        std::wstring statsKey = currentSnap_.filePath + L"|" + std::to_wstring(currentSnap_.timestampUnix) + L"|" +
                                std::to_wstring(currentSnap_.nodes.size()) + L"|" + std::to_wstring(diffTree_.nodes.size()) +
                                L"|" + std::to_wstring(currentDiffNode_);
        if (cache.statsKey != statsKey) {
            if (!currentSnap_.nodes.empty()) {
                uint32_t snapNode = space_ui::FindSnapNodeForDiff(currentSnap_, diffTree_, currentDiffNode_);
                cache.stats = ComputeSubtreeFileStats(currentSnap_, snapNode, 100);
            } else {
                cache.stats = space_ui::BuildStatsFromDiffFallback(diffTree_, currentDiffNode_);
            }
            cache.statsKey = statsKey;
        }

        float dy = wideSplit ? y : (infoRect.bottom + 14.0f);
        const size_t detailCount = spaceDetailLarge_ ? std::min<size_t>(100, cache.stats.topLargeFiles.size()) : cache.stats.typeStats.size();
        const float neededDetailH = std::max(240.0f, static_cast<float>(detailCount) * 32.0f + 80.0f);
        float panelH = wideSplit ? std::max(infoRect.bottom - y, neededDetailH) : neededDetailH;
        D2D1_RECT_F dCard = D2D1::RectF(detailX, dy, detailX + detailW, dy + panelH);
        FillRounded(dCard, 8.0f, palette_.cardBg);
        StrokeRounded(dCard, 8.0f, palette_.border, 1.0f);

        // Tab bar inside detail panel
        float dtx = dCard.left + 12.0f;
        auto dTab = [&](const wchar_t* text, bool active, int idx) {
            float tw = std::clamp(space_ui::MeasureTextW(dwriteFactory_, fmtBadge_, text, 180.0f) + 20.0f, 80.0f, 160.0f);
            D2D1_RECT_F r = D2D1::RectF(dtx, dCard.top + 6.0f, dtx + tw, dCard.top + 36.0f);
            int hi = PushClippedHit(r, view, HitKind::SpaceDetailTab, idx, -1);
            DrawTab(r, text, active, hi >= 0 && hoveredHit_ == hi);
            dtx += tw + 8.0f;
        };
        dTab(sysclean::i18n::Text(L"类型分布"), !spaceDetailLarge_, 0);
        dTab(sysclean::i18n::Text(L"Top 100"), spaceDetailLarge_, 1);

        brush_->SetColor(palette_.divider.ToD2D());
        rt_->DrawLine(D2D1::Point2F(dCard.left, dCard.top + 38.0f), D2D1::Point2F(dCard.right, dCard.top + 38.0f), brush_, 1.0f);

        // Table header
        float rowY = dCard.top + 40.0f;
        const float colSizeW = 92.0f;
        const float colPctW = 62.0f;
        DrawTextLine(sysclean::i18n::Text(spaceDetailLarge_ ? L"名称" : L"类型"),
                     D2D1::RectF(dCard.left + 12.0f, rowY, dCard.right - colSizeW - colPctW - 18.0f, rowY + 30.0f), fmtCaption_, palette_.textMuted);
        DrawTextLine(sysclean::i18n::Text(L"占比"),
                     D2D1::RectF(dCard.right - colSizeW - colPctW - 12.0f, rowY, dCard.right - colSizeW - 12.0f, rowY + 30.0f),
                     fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
        DrawTextLine(sysclean::i18n::Text(L"大小"),
                     D2D1::RectF(dCard.right - colSizeW - 8.0f, rowY, dCard.right - 12.0f, rowY + 30.0f),
                     fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
        rowY += 32.0f;
        brush_->SetColor(palette_.divider.ToD2D());
        rt_->DrawLine(D2D1::Point2F(dCard.left + 8.0f, rowY), D2D1::Point2F(dCard.right - 8.0f, rowY), brush_, 1.0f);

        if (!spaceDetailLarge_) {
            for (size_t i = 0; i < cache.stats.typeStats.size() && rowY + 32.0f <= dCard.bottom; ++i) {
                const auto& ts = cache.stats.typeStats[i];
                D2D1_RECT_F rr = D2D1::RectF(dCard.left + 6.0f, rowY + 1.0f, dCard.right - 6.0f, rowY + 31.0f);
                if (rr.bottom >= view.top && rr.top <= view.bottom) {
                    Color sw = ts.isUnknownSmallBucket ? Hex(palette_.isDark ? 0x455166 : 0x64748B) : space_ui::VisualCatColor(ts.category, palette_.isDark);
                    FillRounded(D2D1::RectF(rr.left + 6.0f, rr.top + 10.0f, rr.left + 16.0f, rr.top + 20.0f), 2.5f, sw);
                    DrawTextLine(ts.label, D2D1::RectF(rr.left + 22.0f, rr.top, rr.right - colSizeW - colPctW - 14.0f, rr.bottom), fmtCaption_, palette_.textPrimary);
                    DrawTextLine(space_ui::FormatPercent1(ts.shareRatio),
                                 D2D1::RectF(rr.right - colSizeW - colPctW - 10.0f, rr.top, rr.right - colSizeW - 8.0f, rr.bottom),
                                 fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                    DrawTextLine(FormatBytes(ts.bytes),
                                 D2D1::RectF(rr.right - colSizeW - 4.0f, rr.top, rr.right - 6.0f, rr.bottom),
                                 fmtRightBody_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                }
                rowY += 32.0f;
            }
            if (cache.stats.typeStats.empty()) {
                DrawTextLine(sysclean::i18n::Text(L"无子项可显示"), D2D1::RectF(dCard.left + 12.0f, rowY + 20.0f, dCard.right - 12.0f, rowY + 50.0f),
                             fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
            }
        } else {
            for (size_t i = 0; i < cache.stats.topLargeFiles.size() && rowY + 32.0f <= dCard.bottom; ++i) {
                const auto& lf = cache.stats.topLargeFiles[i];
                D2D1_RECT_F rr = D2D1::RectF(dCard.left + 6.0f, rowY + 1.0f, dCard.right - 6.0f, rowY + 31.0f);
                if (rr.bottom >= view.top && rr.top <= view.bottom) {
                    int hi = PushClippedHit(rr, view, HitKind::SpaceSelectTopFile, static_cast<int>(i), -1);
                    const bool isSel = (!cache.selectedPath.empty() && EqualsI(cache.selectedPath, lf.fullPath));
                    if (isSel || (hi >= 0 && hoveredHit_ == hi)) {
                        FillRounded(rr, 4.0f, isSel ? palette_.cardActiveBg : palette_.cardHoverBg);
                    }
                    DrawTextLine(lf.name, D2D1::RectF(rr.left + 8.0f, rr.top, rr.right - colSizeW - colPctW - 14.0f, rr.bottom), fmtCaption_, palette_.textPrimary);
                    DrawTextLine(space_ui::FormatPercent1(lf.shareRatio),
                                 D2D1::RectF(rr.right - colSizeW - colPctW - 10.0f, rr.top, rr.right - colSizeW - 8.0f, rr.bottom),
                                 fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                    DrawTextLine(FormatBytes(lf.bytes),
                                 D2D1::RectF(rr.right - colSizeW - 4.0f, rr.top, rr.right - 6.0f, rr.bottom),
                                 fmtRightBody_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                }
                rowY += 32.0f;
            }
            if (cache.stats.topLargeFiles.empty()) {
                DrawTextLine(sysclean::i18n::Text(L"无子项可显示"), D2D1::RectF(dCard.left + 12.0f, rowY + 20.0f, dCard.right - 12.0f, rowY + 50.0f),
                             fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
            }
        }

        spaceContentHeight_ = std::max(infoRect.bottom, dCard.bottom) + spaceScrollOffset_ - startY + 12.0f;
    }

    // =========================================================================
    // MODE 2: INLINE ABNORMAL GROWTH (Section 04)
    // =========================================================================
    else if (spaceViewMode_ == 2) {
        if (!diffTree_.hasBaseline) {
            D2D1_RECT_F card = D2D1::RectF(left + padX, y, left + padX + viewW, y + 168.0f);
            FillRounded(card, 8.0f, palette_.cardBg);
            StrokeRounded(card, 8.0f, palette_.border, 1.0f);
            float cx = (card.left + card.right) * 0.5f;
            DrawTextLine(sysclean::i18n::Text(L"仅一次快照，请建立基线"),
                         D2D1::RectF(card.left + 20.0f, card.top + 32.0f, card.right - 20.0f, card.top + 60.0f),
                         fmtTitle_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_CENTER);
            DrawTextLine(sysclean::i18n::Text(L"当前仅有一份快照，请再创建一份以建立对比基线。"),
                         D2D1::RectF(card.left + 20.0f, card.top + 64.0f, card.right - 20.0f, card.top + 88.0f),
                         fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_CENTER);
            std::wstring bLbl = sysclean::i18n::Text(L"创建基线快照");
            float bw = std::clamp(space_ui::MeasureTextW(dwriteFactory_, fmtCenterBtn_, bLbl, 260.0f) + 32.0f, 150.0f, 240.0f);
            D2D1_RECT_F btn = D2D1::RectF(cx - bw * 0.5f, card.top + 104.0f, cx + bw * 0.5f, card.top + 142.0f);
            int bi = PushClippedHit(btn, view, HitKind::SpaceStartSnapshot, -1, -1);
            DrawButton(btn, bLbl.c_str(), true, false, bi >= 0 && hoveredHit_ == bi, fmtCenterBtn_);
            spaceContentHeight_ = 180.0f;
            rt_->PopAxisAlignedClip();
            return;
        }

        // Compute/cache growth report
        GrowthThresholds thr = space_ui::MakeThresholds(spaceGrowthAppliedAbsMiB_, spaceGrowthAppliedRelMiB_,
                                                        spaceGrowthAppliedRelPct_, spaceGrowthAppliedAdded_);
        std::wstring gKey = baseSnap_.filePath + L"|" + currentSnap_.filePath + L"|" +
                            std::to_wstring(diffTree_.oldTimestampUnix) + L"|" + std::to_wstring(diffTree_.newTimestampUnix) + L"|" +
                            std::to_wstring(spaceGrowthAppliedAbsMiB_) + L"|" + std::to_wstring(spaceGrowthAppliedRelMiB_) + L"|" +
                            std::to_wstring(static_cast<int>(spaceGrowthAppliedRelPct_)) + L"|" +
                            (spaceGrowthAppliedAdded_ ? L"1" : L"0") + L"|" + std::to_wstring(diffTree_.nodes.size());
        if (cache.growthKey != gKey) {
            if (!baseSnap_.nodes.empty() && !currentSnap_.nodes.empty()) {
                cache.growth = AnalyzeGrowth(baseSnap_, currentSnap_, thr);
            } else {
                cache.growth = space_ui::BuildGrowthFromDiffFallback(diffTree_, thr);
            }
            cache.growthKey = gKey;
        }
        const auto& gr = cache.growth;

        // 1. Net change summary card
        D2D1_RECT_F sumCard = D2D1::RectF(left + padX, y, left + padX + viewW, y + 76.0f);
        if (sumCard.bottom >= view.top && sumCard.top <= view.bottom) {
            FillRounded(sumCard, 8.0f, palette_.cardBg);
            StrokeRounded(sumCard, 8.0f, palette_.border, 1.0f);
            Color netCol = gr.totalDeltaBytes > 0 ? palette_.deep : (gr.totalDeltaBytes < 0 ? palette_.safe : palette_.textPrimary);
            std::wstring netStr = std::wstring(sysclean::i18n::Text(L"净变: ")) +
                                  (gr.totalDeltaBytes > 0 ? L"▲ " : (gr.totalDeltaBytes < 0 ? L"▼ " : L"")) +
                                  FormatSignedBytes(gr.totalDeltaBytes);
            DrawTextLine(netStr, D2D1::RectF(sumCard.left + 14.0f, sumCard.top + 8.0f, sumCard.left + 260.0f, sumCard.top + 38.0f), fmtTitle_, netCol);

            std::wstring sizes = std::wstring(sysclean::i18n::Text(L"原大小")) + L": " + FormatBytes(gr.oldTotalBytes) +
                                 L"  →  " + sysclean::i18n::Text(L"当前大小") + L": " + FormatBytes(gr.newTotalBytes);
            DrawTextLine(sizes, D2D1::RectF(sumCard.left + 260.0f, sumCard.top + 10.0f, sumCard.right - 14.0f, sumCard.top + 36.0f),
                         fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);

            std::wstring thrSummary = space_ui::FormatThresholdSummary(spaceGrowthAppliedAbsMiB_, spaceGrowthAppliedRelMiB_,
                                                                       spaceGrowthAppliedRelPct_, spaceGrowthAppliedAdded_);
            DrawTextLine(thrSummary, D2D1::RectF(sumCard.left + 14.0f, sumCard.top + 44.0f, sumCard.right - 14.0f, sumCard.top + 68.0f),
                         fmtCaption_, palette_.textMuted);
        }
        y += 86.0f;

        // 2. Collapsible Advanced Thresholds panel
        if (spaceGrowthThrOpen_) {
            const std::wstring pLbl0 = std::wstring(sysclean::i18n::Text(L"绝对(MiB)")) + L": " + std::to_wstring(spaceGrowthThrAbsMiB_);
            const std::wstring pLbl1 = std::wstring(sysclean::i18n::Text(L"相对最小(MiB)")) + L": " + std::to_wstring(spaceGrowthThrRelMiB_);
            wchar_t pb[32] = {};
            swprintf(pb, 32, L"%.0f%%", spaceGrowthThrRelPct_);
            const std::wstring pLbl2 = std::wstring(sysclean::i18n::Text(L"相对(%)")) + L": " + pb;
            const std::wstring addLbl = sysclean::i18n::Text(L"新增按相对阈值");
            const float bw0 = measureBtn(pLbl0, 112.0f, 200.0f);
            const float bw1 = measureBtn(pLbl1, 112.0f, 200.0f);
            const float bw2 = measureBtn(pLbl2, 112.0f, 200.0f);
            const float addW = measureBtn(addLbl, 128.0f, 210.0f) + 18.0f;

            // Precompute wrapped row count so thrH never overlaps Apply/Reset.
            const float innerAvail = std::max(120.0f, viewW - 24.0f);
            float simX = 0.0f;
            int rows = 1;
            for (float itemW : {bw0, bw1, bw2, addW}) {
                if (simX > 0.0f && simX + itemW > innerAvail) { simX = 0.0f; ++rows; }
                simX += itemW + 8.0f;
            }
            const float thrH = 10.0f + static_cast<float>(rows) * 34.0f + 40.0f;

            D2D1_RECT_F tCard = D2D1::RectF(left + padX, y, left + padX + viewW, y + thrH);
            if (tCard.bottom >= view.top && tCard.top <= view.bottom) {
                FillRounded(tCard, 8.0f, palette_.headerBg);
                StrokeRounded(tCard, 8.0f, palette_.borderStrong, 1.0f);
                float tx = tCard.left + 12.0f;
                float ty = tCard.top + 10.0f;
                auto addPreset = [&](const std::wstring& lbl, float bw, int field) {
                    if (tx > tCard.left + 12.0f && tx + bw > tCard.right - 12.0f) { tx = tCard.left + 12.0f; ty += 34.0f; }
                    D2D1_RECT_F r = D2D1::RectF(tx, ty, tx + bw, ty + 28.0f);
                    int hi = PushClippedHit(r, view, HitKind::SpaceGrowthThrPreset, field, -1);
                    DrawButton(r, lbl.c_str(), false, false, hi >= 0 && hoveredHit_ == hi, fmtBadge_);
                    tx += bw + 8.0f;
                };
                addPreset(pLbl0, bw0, 0);
                addPreset(pLbl1, bw1, 1);
                addPreset(pLbl2, bw2, 2);

                if (tx > tCard.left + 12.0f && tx + addW > tCard.right - 12.0f) { tx = tCard.left + 12.0f; ty += 34.0f; }
                D2D1_RECT_F addR = D2D1::RectF(tx, ty, tx + addW, ty + 28.0f);
                int ai = PushClippedHit(addR, view, HitKind::SpaceGrowthThrToggleAdded, -1, -1);
                DrawCheckbox(D2D1::RectF(addR.left + 4.0f, addR.top + 5.0f, addR.left + 22.0f, addR.top + 23.0f),
                             spaceGrowthThrAdded_ ? 2 : 0, false, ai >= 0 && hoveredHit_ == ai);
                DrawTextLine(addLbl, D2D1::RectF(addR.left + 28.0f, addR.top, addR.right, addR.bottom), fmtCaption_, palette_.textPrimary);

                // Apply & Reset on bottom right
                const std::wstring appLbl = sysclean::i18n::Text(L"应用阈值");
                const std::wstring rstLbl = sysclean::i18n::Text(L"恢复默认");
                float rstW = measureBtn(rstLbl, 80.0f, 140.0f);
                float appW = measureBtn(appLbl, 84.0f, 140.0f);
                D2D1_RECT_F appR = D2D1::RectF(tCard.right - 12.0f - appW, tCard.bottom - 36.0f, tCard.right - 12.0f, tCard.bottom - 8.0f);
                D2D1_RECT_F rstR = D2D1::RectF(appR.left - 8.0f - rstW, tCard.bottom - 36.0f, appR.left - 8.0f, tCard.bottom - 8.0f);
                int ri = PushClippedHit(rstR, view, HitKind::SpaceGrowthThrReset, -1, -1);
                int api = PushClippedHit(appR, view, HitKind::SpaceGrowthThrApply, -1, -1);
                DrawButton(rstR, rstLbl.c_str(), false, false, ri >= 0 && hoveredHit_ == ri, fmtBadge_);
                DrawButton(appR, appLbl.c_str(), true, false, api >= 0 && hoveredHit_ == api, fmtBadge_);

                bool dirty = (spaceGrowthThrAbsMiB_ != spaceGrowthAppliedAbsMiB_ ||
                              spaceGrowthThrRelMiB_ != spaceGrowthAppliedRelMiB_ ||
                              std::fabs(spaceGrowthThrRelPct_ - spaceGrowthAppliedRelPct_) > 0.01 ||
                              spaceGrowthThrAdded_ != spaceGrowthAppliedAdded_);
                DrawTextLine(sysclean::i18n::Text(dirty ? L"阈值已更新，点击「应用阈值」生效。" : L"点击来源筛选明细；新增/移除不强算百分比。"),
                             D2D1::RectF(tCard.left + 12.0f, tCard.bottom - 34.0f, rstR.left - 10.0f, tCard.bottom - 8.0f),
                             fmtCaption_, dirty ? palette_.moderate : palette_.textMuted);
            }
            y += thrH + 10.0f;
        }

        // 3. Trend chart (actual date spacing, no forecast for 2 points)
        std::wstring tKey = spaceRootPath_ + L"|" + std::to_wstring(snapshots_.size()) + L"|" +
                            (snapshots_.empty() ? L"" : (std::to_wstring(snapshots_.front().timestampUnix) + L"|" +
                                                         std::to_wstring(snapshots_.back().timestampUnix)));
        if (cache.trendKey != tKey) {
            cache.trend = BuildTrendFromMetadata(snapshots_, spaceRootPath_);
            cache.trendKey = tKey;
        }
        const auto& tr = cache.trend;
        const bool wideTrend = (viewW >= 920.0f);
        const float chartW = wideTrend ? std::floor(viewW * 0.50f) : viewW;
        const float attrW = wideTrend ? (viewW - chartW - 12.0f) : viewW;
        const float attrX = wideTrend ? (left + padX + chartW + 12.0f) : (left + padX);
        const float upperH = 176.0f;

        // Trend Card
        D2D1_RECT_F cCard = D2D1::RectF(left + padX, y, left + padX + chartW, y + upperH);
        if (cCard.bottom >= view.top && cCard.top <= view.bottom) {
            FillRounded(cCard, 8.0f, palette_.cardBg);
            StrokeRounded(cCard, 8.0f, palette_.border, 1.0f);
            DrawTextLine(sysclean::i18n::Text(L"快照趋势（按实际日期间距）"),
                         D2D1::RectF(cCard.left + 12.0f, cCard.top + 8.0f, cCard.right - 140.0f, cCard.top + 30.0f),
                         fmtBodyBold_, palette_.textPrimary);
            if (tr.points.size() == 2) {
                DrawTextLine(sysclean::i18n::Text(L"两点不作趋势预测"),
                             D2D1::RectF(cCard.left + 12.0f, cCard.top + 8.0f, cCard.right - 12.0f, cCard.top + 30.0f),
                             fmtCaption_, palette_.moderate, DWRITE_TEXT_ALIGNMENT_TRAILING);
            }
            if (tr.points.size() >= 2) {
                const float padL = 62.0f;
                float gx = cCard.left + padL, gright = cCard.right - 18.0f;
                float gy = cCard.top + 42.0f, gbot = cCard.bottom - 30.0f;
                float gw = std::max(40.0f, gright - gx);
                float gh = std::max(30.0f, gbot - gy);

                uint64_t tMin = tr.points.front().timestampUnix;
                uint64_t tMax = tr.points.back().timestampUnix;
                double tSpan = tMax > tMin ? static_cast<double>(tMax - tMin) : 1.0;
                uint64_t bMin = tr.minBytes;
                uint64_t bMax = tr.maxBytes;
                double bSpan = bMax > bMin ? static_cast<double>(bMax - bMin) : std::max<double>(1.0, static_cast<double>(bMax) * 0.1);

                brush_->SetColor(palette_.divider.ToD2D());
                rt_->DrawLine(D2D1::Point2F(gx, gy), D2D1::Point2F(gright, gy), brush_, 0.8f);
                rt_->DrawLine(D2D1::Point2F(gx, gbot), D2D1::Point2F(gright, gbot), brush_, 1.0f);
                DrawTextLine(FormatBytes(bMax), D2D1::RectF(cCard.left + 6.0f, gy - 9.0f, gx - 6.0f, gy + 9.0f),
                             fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
                DrawTextLine(FormatBytes(bMin), D2D1::RectF(cCard.left + 6.0f, gbot - 9.0f, gx - 6.0f, gbot + 9.0f),
                             fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);

                std::vector<D2D1_POINT_2F> pts;
                pts.reserve(tr.points.size());
                for (size_t i = 0; i < tr.points.size(); ++i) {
                    const auto& pt = tr.points[i];
                    float pxRatio = (tMax > tMin) ? static_cast<float>((pt.timestampUnix - tMin) / tSpan)
                                                  : (static_cast<float>(i) / static_cast<float>(std::max<size_t>(1, tr.points.size() - 1)));
                    float pyRatio = static_cast<float>((pt.totalBytes - bMin) / bSpan);
                    pts.push_back(D2D1::Point2F(gx + pxRatio * gw, gbot - std::clamp(pyRatio, 0.0f, 1.0f) * (gh - 8.0f) - 4.0f));
                }
                brush_->SetColor(palette_.accent.ToD2D());
                for (size_t i = 1; i < pts.size(); ++i) {
                    rt_->DrawLine(pts[i - 1], pts[i], brush_, 2.0f);
                }
                float prevRight = -1e9f;
                for (size_t i = 0; i < pts.size(); ++i) {
                    rt_->FillEllipse(D2D1::Ellipse(pts[i], 4.0f, 4.0f), brush_);
                    if (i == 0 || i + 1 == pts.size() || tr.points.size() <= 4) {
                        const std::wstring& lbl = tr.points[i].shortDateText;
                        const float halfW = std::max(26.0f, space_ui::MeasureTextW(dwriteFactory_, fmtCaption_, lbl, 120.0f) * 0.5f + 2.0f);
                        const float lblLeft = std::max(cCard.left + 4.0f, std::min(cCard.right - 4.0f - halfW * 2.0f, pts[i].x - halfW));
                        const float lblRight = std::min(cCard.right - 4.0f, lblLeft + halfW * 2.0f);
                        if (i > 0 && i + 1 < pts.size() && lblLeft < prevRight + 4.0f) continue;
                        if (i + 1 == pts.size() && lblLeft < prevRight + 4.0f) continue;
                        DrawTextLine(lbl,
                                     D2D1::RectF(lblLeft, gbot + 4.0f, lblRight, cCard.bottom - 4.0f),
                                     fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
                        prevRight = lblRight;
                    }
                }
            } else {
                DrawTextLine(sysclean::i18n::Text(L"暂无趋势数据，请先创建快照。"),
                             D2D1::RectF(cCard.left + 12.0f, cCard.top + 60.0f, cCard.right - 12.0f, cCard.top + 90.0f),
                             fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
            }
        }

        // Source Attribution Summary Card
        float attrY = wideTrend ? y : (cCard.bottom + 10.0f);
        D2D1_RECT_F aCard = D2D1::RectF(attrX, attrY, attrX + attrW, attrY + upperH);
        if (aCard.bottom >= view.top && aCard.top <= view.bottom) {
            FillRounded(aCard, 8.0f, palette_.cardBg);
            StrokeRounded(aCard, 8.0f, palette_.border, 1.0f);
            DrawTextLine(sysclean::i18n::Text(L"归因来源汇总"),
                         D2D1::RectF(aCard.left + 12.0f, aCard.top + 8.0f, aCard.right - 12.0f, aCard.top + 30.0f),
                         fmtBodyBold_, palette_.textPrimary);

            float ary = aCard.top + 34.0f;
            const float aNetW = 86.0f, aCntW = 40.0f;
            const bool showGS = (attrW >= 420.0f);
            const float aGrowW = showGS ? 78.0f : 0.0f;
            const float aShrW = showGS ? 78.0f : 0.0f;
            DrawTextLine(sysclean::i18n::Text(L"来源"), D2D1::RectF(aCard.left + 12.0f, ary, aCard.right - aNetW - aGrowW - aShrW - aCntW - 14.0f, ary + 22.0f), fmtCaption_, palette_.textMuted);
            DrawTextLine(sysclean::i18n::Text(L"净变化"), D2D1::RectF(aCard.right - aNetW - aGrowW - aShrW - aCntW - 10.0f, ary, aCard.right - aGrowW - aShrW - aCntW - 10.0f, ary + 22.0f), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
            if (showGS) {
                DrawTextLine(sysclean::i18n::Text(L"增长"), D2D1::RectF(aCard.right - aGrowW - aShrW - aCntW - 8.0f, ary, aCard.right - aShrW - aCntW - 8.0f, ary + 22.0f), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
                DrawTextLine(sysclean::i18n::Text(L"缩减"), D2D1::RectF(aCard.right - aShrW - aCntW - 6.0f, ary, aCard.right - aCntW - 6.0f, ary + 22.0f), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
            }
            DrawTextLine(sysclean::i18n::Text(L"项数"), D2D1::RectF(aCard.right - aCntW - 8.0f, ary, aCard.right - 10.0f, ary + 22.0f), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
            ary += 24.0f;

            for (size_t i = 0; i < gr.attributionTotals.size() && ary + 26.0f <= aCard.bottom - 4.0f; ++i) {
                const auto& as = gr.attributionTotals[i];
                D2D1_RECT_F rr = D2D1::RectF(aCard.left + 6.0f, ary, aCard.right - 6.0f, ary + 25.0f);
                int si = PushClippedHit(rr, view, HitKind::SpaceGrowthSourceSelect, static_cast<int>(as.source), -1);
                bool active = (spaceGrowthSource_ == static_cast<int>(as.source));
                if (active || (si >= 0 && hoveredHit_ == si)) {
                    FillRounded(rr, 4.0f, active ? palette_.cardActiveBg : palette_.cardHoverBg);
                }
                std::wstring lbl = as.label.empty() ? std::wstring(sysclean::i18n::Display(AttributionSourceLabel(as.source))) : as.label;
                DrawTextLine(lbl, D2D1::RectF(rr.left + 6.0f, rr.top, rr.right - aNetW - aGrowW - aShrW - aCntW - 10.0f, rr.bottom), fmtCaption_, active ? palette_.accent : palette_.textPrimary);
                Color nc = as.netDeltaBytes > 0 ? palette_.deep : (as.netDeltaBytes < 0 ? palette_.safe : palette_.textMuted);
                DrawTextLine(FormatSignedBytes(as.netDeltaBytes), D2D1::RectF(rr.right - aNetW - aGrowW - aShrW - aCntW - 6.0f, rr.top, rr.right - aGrowW - aShrW - aCntW - 6.0f, rr.bottom), fmtCaption_, nc, DWRITE_TEXT_ALIGNMENT_TRAILING);
                if (showGS) {
                    DrawTextLine(as.growthBytes > 0 ? (L"+" + FormatBytes(as.growthBytes)) : L"—",
                                 D2D1::RectF(rr.right - aGrowW - aShrW - aCntW - 4.0f, rr.top, rr.right - aShrW - aCntW - 4.0f, rr.bottom), fmtCaption_, palette_.deep, DWRITE_TEXT_ALIGNMENT_TRAILING);
                    DrawTextLine(as.shrinkBytes > 0 ? (L"−" + FormatBytes(as.shrinkBytes)) : L"—",
                                 D2D1::RectF(rr.right - aShrW - aCntW - 2.0f, rr.top, rr.right - aCntW - 2.0f, rr.bottom), fmtCaption_, palette_.safe, DWRITE_TEXT_ALIGNMENT_TRAILING);
                }
                DrawTextLine(std::to_wstring(as.hotspotCount), D2D1::RectF(rr.right - aCntW - 2.0f, rr.top, rr.right - 4.0f, rr.bottom), fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                ary += 27.0f;
            }
            if (gr.attributionTotals.empty()) {
                DrawTextLine(sysclean::i18n::Text(L"没有符合当前筛选和阈值的异常项。"),
                             D2D1::RectF(aCard.left + 12.0f, ary + 18.0f, aCard.right - 12.0f, ary + 46.0f),
                             fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
            }
        }

        y = (wideTrend ? cCard.bottom : aCard.bottom) + 12.0f;

        // 4. Filtered Hotspot Detail Table (cached in spaceCache_)
        std::wstring fKey = gKey + L"|" + std::to_wstring(spaceGrowthSource_) + L"|" + std::to_wstring(spaceGrowthFilter_);
        if (cache.filteredHotspotsKey != fKey) {
            cache.filteredHotspots.clear();
            auto matchFilter = [&](const GrowthHotspot& gh) {
                if (spaceGrowthSource_ >= 0 && static_cast<int>(gh.attribution.source) != spaceGrowthSource_) return false;
                if (spaceGrowthFilter_ == 1) return gh.deltaBytes > 0;
                if (spaceGrowthFilter_ == 2) return gh.deltaBytes < 0;
                if (spaceGrowthFilter_ == 3) return gh.isNew || gh.status == DiffStatus::Added || gh.status == DiffStatus::Removed;
                return true;
            };
            for (const auto& gh : gr.growthHotspots) if (matchFilter(gh)) cache.filteredHotspots.push_back(gh);
            for (const auto& gh : gr.shrinkHotspots) if (matchFilter(gh)) cache.filteredHotspots.push_back(gh);
            cache.filteredHotspotsKey = std::move(fKey);
        }

        DrawTextLine(sysclean::i18n::Text(L"增长热点明细"),
                     D2D1::RectF(left + padX, y, left + padX + viewW, y + 24.0f), fmtBodyBold_, palette_.textPrimary);
        y += 28.0f;

        const bool showOldPct = (viewW >= 820.0f);
        const float cStW = 68.0f, cSrcW = (viewW >= 720.0f) ? 110.0f : 0.0f;
        const float cCurW = 86.0f, cChgW = 94.0f;
        const float cOldW = showOldPct ? 84.0f : 0.0f;
        const float cPctW = showOldPct ? 66.0f : 0.0f;
        const float cActW = 30.0f;

        D2D1_RECT_F th = D2D1::RectF(left + padX, y, left + padX + viewW, y + 30.0f);
        if (th.bottom >= view.top && th.top <= view.bottom) {
            FillRounded(th, 6.0f, palette_.headerBg);
            float x = th.left + 8.0f;
            DrawTextLine(sysclean::i18n::Text(L"状态"), D2D1::RectF(x, th.top, x + cStW, th.bottom), fmtCaption_, palette_.textMuted);
            x += cStW + 4.0f;
            if (cSrcW > 0.0f) {
                DrawTextLine(sysclean::i18n::Text(L"来源"), D2D1::RectF(x, th.top, x + cSrcW, th.bottom), fmtCaption_, palette_.textMuted);
                x += cSrcW + 4.0f;
            }
            float rx = th.right - cActW - 6.0f;
            DrawTextLine(sysclean::i18n::Text(L"变化"), D2D1::RectF(rx - cChgW, th.top, rx, th.bottom), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
            rx -= cChgW + 8.0f;
            DrawTextLine(sysclean::i18n::Text(L"当前大小"), D2D1::RectF(rx - cCurW, th.top, rx, th.bottom), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
            rx -= cCurW + 8.0f;
            if (showOldPct) {
                DrawTextLine(sysclean::i18n::Text(L"原大小"), D2D1::RectF(rx - cOldW, th.top, rx, th.bottom), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
                rx -= cOldW + 8.0f;
                DrawTextLine(sysclean::i18n::Text(L"幅度"), D2D1::RectF(rx - cPctW, th.top, rx, th.bottom), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
                rx -= cPctW + 8.0f;
            }
            DrawTextLine(sysclean::i18n::Text(L"路径"), D2D1::RectF(x, th.top, rx, th.bottom), fmtCaption_, palette_.textMuted);
        }
        y += 34.0f;

        for (size_t i = 0; i < cache.filteredHotspots.size(); ++i) {
            const auto& gh = cache.filteredHotspots[i];
            D2D1_RECT_F rr = D2D1::RectF(left + padX, y, left + padX + viewW, y + 38.0f);
            if (rr.bottom >= view.top - 12.0f && rr.top <= view.bottom + 12.0f) {
                int ri = PushClippedHit(rr, view, HitKind::SpaceGrowthRowSelect, static_cast<int>(i), -1);
                bool sel = (spaceGrowthSelectedIdx_ == static_cast<int>(i));
                FillRounded(rr, 6.0f, sel ? palette_.cardActiveBg : (ri >= 0 && hoveredHit_ == ri ? palette_.cardHoverBg : palette_.cardBg));
                StrokeRounded(rr, 6.0f, palette_.border, 0.8f);

                float x = rr.left + 8.0f;
                Color sc = space_ui::DiffStatusColor(gh.status, palette_);
                DrawTextLine(std::wstring(space_ui::DiffStatusSym(gh.status)) + L" " + space_ui::DiffStatusText(gh.status),
                             D2D1::RectF(x, rr.top, x + cStW, rr.bottom), fmtCaption_, sc);
                x += cStW + 4.0f;
                if (cSrcW > 0.0f) {
                    std::wstring src = gh.attribution.source == AttributionSource::PathOnly
                                           ? std::wstring(sysclean::i18n::Display(AttributionSourceLabel(gh.attribution.source)))
                                           : gh.attribution.label;
                    DrawTextLine(src, D2D1::RectF(x, rr.top, x + cSrcW, rr.bottom), fmtCaption_, palette_.textSecondary);
                    x += cSrcW + 4.0f;
                }
                float rx = rr.right - cActW - 6.0f;
                DrawTextLine(FormatSignedBytes(gh.deltaBytes), D2D1::RectF(rx - cChgW, rr.top, rx, rr.bottom), fmtRightBody_, sc, DWRITE_TEXT_ALIGNMENT_TRAILING);
                rx -= cChgW + 8.0f;
                DrawTextLine(FormatBytes(gh.newBytes), D2D1::RectF(rx - cCurW, rr.top, rx, rr.bottom), fmtCaption_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                rx -= cCurW + 8.0f;
                if (showOldPct) {
                    DrawTextLine(FormatBytes(gh.oldBytes), D2D1::RectF(rx - cOldW, rr.top, rx, rr.bottom), fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                    rx -= cOldW + 8.0f;
                    DrawTextLine(space_ui::FormatGrowthPctSafe(gh.growthPercent, gh.isNew, gh.status),
                                 D2D1::RectF(rx - cPctW, rr.top, rx, rr.bottom), fmtCaption_,
                                 (gh.isNew || gh.status == DiffStatus::Added) ? palette_.moderate : palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                    rx -= cPctW + 8.0f;
                }
                DrawTextLine(gh.fullPath.empty() ? gh.relativePath : gh.fullPath, D2D1::RectF(x, rr.top, rx, rr.bottom), fmtMono_, palette_.textPrimary);

                if (!gh.isSmallFilesAggregate && space_ui::IsPotentialLocalPath(gh.fullPath)) {
                    D2D1_RECT_F op = D2D1::RectF(rr.right - 30.0f, rr.top + 7.0f, rr.right - 6.0f, rr.bottom - 7.0f);
                    int oi = PushClippedHit(op, view, HitKind::SpaceOpenExplorer, static_cast<int>(gh.diffNodeIdx), -1);
                    DrawTextLine(L"↗", op, fmtCenterBtn_, oi >= 0 && hoveredHit_ == oi ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
                }
            }
            y += 42.0f;
        }
        if (cache.filteredHotspots.empty()) {
            DrawTextLine(sysclean::i18n::Text(L"没有符合当前筛选和阈值的异常项。"),
                         D2D1::RectF(left + padX, y + 20.0f, left + padX + viewW, y + 52.0f),
                         fmtBody_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
            y += 64.0f;
        }

        spaceContentHeight_ = (y + spaceScrollOffset_) - startY + 12.0f;
    }

    // =========================================================================
    // MODE 0: DETAIL LIST (Improved bilingual & narrow-window layout)
    // =========================================================================
    else {
        // Single-snapshot baseline notice
        if (!diffTree_.hasBaseline) {
            D2D1_RECT_F notice = D2D1::RectF(left + padX, y, left + padX + viewW, y + 44.0f);
            if (notice.bottom >= view.top && notice.top <= view.bottom) {
                FillRounded(notice, 8.0f, palette_.moderateSoft);
                StrokeRounded(notice, 8.0f, palette_.moderate, 0.8f);
                const std::wstring bLbl = sysclean::i18n::Text(L"创建基线快照");
                float bw = measureBtn(bLbl, 108.0f, 180.0f);
                D2D1_RECT_F btn = D2D1::RectF(notice.right - 10.0f - bw, notice.top + 8.0f, notice.right - 10.0f, notice.bottom - 8.0f);
                int bi = PushClippedHit(btn, view, HitKind::SpaceStartSnapshot, -1, -1);
                DrawButton(btn, bLbl.c_str(), false, false, bi >= 0 && hoveredHit_ == bi, fmtBadge_);
                DrawTextLine(sysclean::i18n::Text(L"当前仅有一份快照，请再创建一份以建立对比基线。"),
                             D2D1::RectF(notice.left + 12.0f, notice.top, btn.left - 10.0f, notice.bottom), fmtCaption_, palette_.textPrimary);
            }
            y += 52.0f;
        }

        // Hotspots Quick-Jump Strip
        if (diffTree_.hasBaseline && (!diffTree_.topGrowthHotspots.empty() || !diffTree_.topShrinkHotspots.empty())) {
            D2D1_RECT_F strip = D2D1::RectF(left + padX, y, left + padX + viewW, y + 60.0f);
            if (strip.bottom >= view.top && strip.top <= view.bottom) {
                FillRounded(strip, 8.0f, palette_.cardBg);
                StrokeRounded(strip, 8.0f, palette_.border, 1.0f);
                DrawTextLine(sysclean::i18n::Text(L"根因热点速跳"),
                             D2D1::RectF(strip.left + 14.0f, strip.top + 6.0f, strip.right - 14.0f, strip.top + 24.0f),
                             fmtCaption_, palette_.textMuted);

                float hx = strip.left + 14.0f;
                float hy = strip.top + 26.0f;
                auto drawChip = [&](const DiffHotspot& hs, bool isGrowth) {
                    std::wstring txt = (isGrowth ? L"▲ " : L"▼ ") + hs.relativePath + L"  " + FormatSignedBytes(hs.deltaBytes);
                    if (txt.size() > 38) txt = space_ui::MiddleEllipsis(txt, 36);
                    float cw = std::min(280.0f, std::max(120.0f, space_ui::MeasureTextW(dwriteFactory_, fmtCaption_, txt, 300.0f) + 18.0f));
                    if (hx + cw > strip.right - 12.0f) return;
                    D2D1_RECT_F cr = D2D1::RectF(hx, hy, hx + cw, hy + 24.0f);
                    int hi = PushClippedHit(cr, view, HitKind::SpaceJumpHotspot, static_cast<int>(hs.diffNodeIdx), -1);
                    FillRounded(cr, 6.0f, isGrowth ? palette_.deepSoft : palette_.safeSoft);
                    if (hi >= 0 && hoveredHit_ == hi) StrokeRounded(cr, 6.0f, isGrowth ? palette_.deep : palette_.safe, 1.0f);
                    DrawTextLine(txt, D2D1::RectF(cr.left + 8.0f, cr.top, cr.right - 8.0f, cr.bottom),
                                 fmtCaption_, isGrowth ? palette_.deep : palette_.safe);
                    hx += cw + 8.0f;
                };
                for (size_t i = 0; i < std::min<size_t>(2, diffTree_.topGrowthHotspots.size()); ++i)
                    drawChip(diffTree_.topGrowthHotspots[i], true);
                for (size_t i = 0; i < std::min<size_t>(2, diffTree_.topShrinkHotspots.size()); ++i)
                    drawChip(diffTree_.topShrinkHotspots[i], false);
            }
            y += 70.0f;
        }

        // Gather & sort children of currentDiffNode_ (cached in spaceCache_)
        const auto& curNode = diffTree_.nodes[currentDiffNode_];
        std::wstring scKey = std::to_wstring(currentDiffNode_) + L"|" +
                             std::to_wstring(static_cast<int>(spaceSort_)) + L"|" +
                             std::to_wstring(diffTree_.nodes.size()) + L"|" +
                             std::to_wstring(curNode.children.size()) + L"|" +
                             std::to_wstring(diffTree_.newTimestampUnix) + L"|" +
                             std::to_wstring(diffTree_.oldTimestampUnix);
        if (cache.sortedChildrenKey != scKey) {
            cache.sortedChildren = curNode.children;
            std::sort(cache.sortedChildren.begin(), cache.sortedChildren.end(), [&](uint32_t a, uint32_t b) {
                const auto& na = diffTree_.nodes[a];
                const auto& nb = diffTree_.nodes[b];
                if (spaceSort_ == SpaceSort::GrowthDesc) return na.deltaBytes > nb.deltaBytes;
                if (spaceSort_ == SpaceSort::ShrinkAsc) return na.deltaBytes < nb.deltaBytes;
                return na.newBytes > nb.newBytes;
            });
            cache.sortedChildrenKey = std::move(scKey);
        }
        const auto& children = cache.sortedChildren;

        int64_t maxAbsDelta = 1;
        uint64_t parentNewTotal = std::max<uint64_t>(1, curNode.newBytes);
        for (uint32_t ci : children) {
            int64_t ad = diffTree_.nodes[ci].deltaBytes < 0 ? -diffTree_.nodes[ci].deltaBytes : diffTree_.nodes[ci].deltaBytes;
            if (ad > maxAbsDelta) maxAbsDelta = ad;
        }

        const bool showBars = (viewW >= 780.0f);
        const float colDeltaW = 88.0f;
        const float colSizeW = (viewW >= 620.0f) ? 132.0f : 86.0f;
        const float colActW = 30.0f;

        for (uint32_t ci : children) {
            const auto& dn = diffTree_.nodes[ci];
            D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + viewW, y + 48.0f);
            if (row.bottom >= view.top - 16.0f && row.top <= view.bottom + 16.0f) {
                int rIdx = PushClippedHit(row, view, HitKind::SpaceSelectRow, static_cast<int>(ci), -1);
                D2D1_RECT_F openBtn = D2D1::RectF(row.right - 34.0f, row.top + 10.0f, row.right - 8.0f, row.bottom - 10.0f);
                int oIdx = -1;
                if (!dn.isSmallFilesAggregate && space_ui::IsPotentialLocalPath(diffTree_.BuildFullPath(ci))) {
                    oIdx = PushClippedHit(openBtn, view, HitKind::SpaceOpenExplorer, static_cast<int>(ci), -1);
                }
                FillRounded(row, 8.0f,
                            (spaceSelectedNode_ == static_cast<int>(ci)) ? palette_.cardActiveBg
                            : ((rIdx >= 0 && hoveredHit_ == rIdx) || (oIdx >= 0 && hoveredHit_ == oIdx)) ? palette_.cardHoverBg
                            : palette_.cardBg);
                StrokeRounded(row, 8.0f, palette_.border, 1.0f);

                Color iconColor = dn.isSmallFilesAggregate ? palette_.textMuted : (dn.isFile ? palette_.categoryColors[0] : palette_.moderate);
                D2D1_RECT_F ic = D2D1::RectF(row.left + 12.0f, row.top + 14.0f, row.left + 32.0f, row.top + 34.0f);
                if (dn.isSmallFilesAggregate) {
                    FillRounded(ic, 4.0f, palette_.lockedSoft);
                    DrawTextLine(L"···", ic, fmtBadge_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
                } else if (dn.isFile) {
                    FillRounded(ic, 4.0f, palette_.accentSoft);
                    DrawTextLine(L"F", ic, fmtBadge_, palette_.accent, DWRITE_TEXT_ALIGNMENT_CENTER);
                } else {
                    FillRounded(D2D1::RectF(ic.left, ic.top + 4.0f, ic.right, ic.bottom - 2.0f), 3.0f, iconColor);
                }

                float rightReserve = colActW + colDeltaW + colSizeW + (showBars ? 160.0f : 18.0f);
                float nameMaxR = std::max(row.left + 140.0f, row.right - rightReserve);
                DrawTextLine(dn.name, D2D1::RectF(row.left + 42.0f, row.top + 6.0f, nameMaxR, row.top + 26.0f), fmtBodyBold_, palette_.textPrimary);

                std::wstring sub = dn.isFile
                                       ? sysclean::i18n::Text(L"大文件节点")
                                       : (FormatCount(dn.newFiles) + sysclean::i18n::Text(L" 文件") +
                                          (diffTree_.hasBaseline && dn.deltaFiles != 0
                                               ? (L" (" + std::wstring(dn.deltaFiles > 0 ? L"+" : L"") + std::to_wstring(dn.deltaFiles) + L")")
                                               : L""));
                if (dn.status == DiffStatus::Added) sub = sysclean::i18n::Text(L"[新增] ") + sub;
                else if (dn.status == DiffStatus::Removed) sub = sysclean::i18n::Text(L"[已删除] ") + sub;
                DrawTextLine(sub, D2D1::RectF(row.left + 42.0f, row.top + 26.0f, nameMaxR, row.top + 44.0f),
                             fmtCaption_, dn.status == DiffStatus::Added ? palette_.deep : (dn.status == DiffStatus::Removed ? palette_.safe : palette_.textMuted));

                if (showBars) {
                    float barRight = row.right - colActW - colDeltaW - colSizeW - 14.0f;
                    float barLeft = barRight - 134.0f;
                    if (barLeft > row.left + 170.0f) {
                        D2D1_RECT_F szTrack = D2D1::RectF(barLeft, row.top + 15.0f, barRight, row.top + 21.0f);
                        FillRounded(szTrack, 3.0f, palette_.trackBg);
                        float szPct = std::clamp(static_cast<float>(dn.newBytes) / static_cast<float>(parentNewTotal), 0.0f, 1.0f);
                        if (szPct > 0.0f)
                            FillRounded(D2D1::RectF(szTrack.left, szTrack.top, szTrack.left + std::max(3.0f, 134.0f * szPct), szTrack.bottom), 3.0f, palette_.accent);
                        if (diffTree_.hasBaseline && dn.deltaBytes != 0) {
                            D2D1_RECT_F dlTrack = D2D1::RectF(barLeft, row.top + 27.0f, barRight, row.top + 33.0f);
                            FillRounded(dlTrack, 3.0f, palette_.trackBg);
                            int64_t absDelta = dn.deltaBytes < 0 ? -dn.deltaBytes : dn.deltaBytes;
                            float dPct = std::clamp(static_cast<float>(absDelta) / static_cast<float>(maxAbsDelta), 0.0f, 1.0f);
                            FillRounded(D2D1::RectF(dlTrack.left, dlTrack.top, dlTrack.left + std::max(3.0f, 134.0f * dPct), dlTrack.bottom), 3.0f, dn.deltaBytes > 0 ? palette_.deep : palette_.safe);
                        }
                    }
                }

                std::wstring sizeText = (diffTree_.hasBaseline && viewW >= 620.0f)
                                            ? (FormatBytes(dn.oldBytes) + L" → " + FormatBytes(dn.newBytes))
                                            : FormatBytes(dn.newBytes);
                DrawTextLine(sizeText, D2D1::RectF(row.right - colActW - colDeltaW - colSizeW - 4.0f, row.top + 6.0f,
                                                   row.right - colActW - colDeltaW - 4.0f, row.top + 42.0f),
                             fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);

                Color dTextCol = dn.deltaBytes > 0 ? palette_.deep : (dn.deltaBytes < 0 ? palette_.safe : palette_.textMuted);
                DrawTextLine(diffTree_.hasBaseline ? FormatSignedBytes(dn.deltaBytes) : L"—",
                             D2D1::RectF(row.right - colActW - colDeltaW - 2.0f, row.top + 6.0f, row.right - colActW - 6.0f, row.top + 42.0f),
                             fmtRightBody_, dTextCol, DWRITE_TEXT_ALIGNMENT_TRAILING);

                if (oIdx >= 0) {
                    DrawTextLine(L"↗", openBtn, fmtCenterBtn_, (hoveredHit_ == oIdx) ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
                }
            }
            y += 54.0f;
        }

        if (children.empty()) {
            DrawTextLine(sysclean::i18n::Text(L"该目录下无子目录或 >=8MB 大文件"),
                         D2D1::RectF(view.left + 20.0f, view.top + 120.0f, view.right - 20.0f, view.top + 160.0f),
                         fmtTitle_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
        }

        spaceContentHeight_ = (y + spaceScrollOffset_) - startY;
    }

    // Slim scrollbar thumb
    float viewH = view.bottom - view.top;
    if (spaceContentHeight_ > viewH) {
        float ratio = viewH / spaceContentHeight_;
        float thumbH = std::max(32.0f, viewH * ratio);
        float maxScroll = spaceContentHeight_ - viewH + 28.0f;
        float posRatio = maxScroll > 0.0f ? (spaceScrollOffset_ / maxScroll) : 0.0f;
        float ty = view.top + (viewH - thumbH) * std::clamp(posRatio, 0.0f, 1.0f);
        FillRounded(D2D1::RectF(w - 10.0f, ty + 2.0f, w - 4.0f, ty + thumbH - 2.0f), 3.0f, palette_.scrollThumb);
    }

    rt_->PopAxisAlignedClip();
}

void MainWindow::DrawDupInspector(float w, float h) {
    const float padX = DipWidth() < 1000.0f ? 16.0f : 20.0f;
    const float left = 0.0f;
    const float top = kHeaderHeight + 150.0f;
    const float bottom = h - kStatusBarHeight;
    auto measureBtn = [&](const std::wstring& s, float minW = 68.0f, float maxW = 240.0f) {
        return std::clamp(space_ui::MeasureTextW(dwriteFactory_, fmtBadge_, s, 300.0f) + 24.0f, minW, maxW);
    };

    D2D1_RECT_F tb = D2D1::RectF(left, top, w, top + kToolbarHeight);
    brush_->SetColor(palette_.windowBg.ToD2D());
    rt_->FillRectangle(tb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(left, tb.bottom), D2D1::Point2F(w, tb.bottom), brush_, 1.0f);

    const bool dupBusy = dupScanning_ || dupRecycling_;
    const bool readOnlyMode = dupReport_.rootPath.empty() ? dupMetadataOnly_ : dupReport_.metadataOnly;
    uint64_t selB = dupReport_.TotalSelectedBytes();
    size_t selC = dupReport_.TotalSelectedCount();

    float rightX = w - padX;
    if (dupRecycling_) {
        float px = rightX;
        DrawPillBadge(px, (tb.top + tb.bottom) * 0.5f, sysclean::i18n::Text(L"正在回收"),
                      palette_.accent, palette_.accentSoft, false);
        rightX = px - 8.0f;
    } else if (!dupBusy && !dupReport_.metadataOnly && !dupReport_.rootPath.empty() && selC > 0) {
        std::wstring cleanLbl = sysclean::i18n::Text(L"移至回收站 (") + FormatBytes(selB) + L")";
        float cw = measureBtn(cleanLbl, 130.0f, 240.0f);
        D2D1_RECT_F cleanBtn = D2D1::RectF(rightX - cw, tb.top + 11.0f, rightX, tb.bottom - 11.0f);
        int ci = static_cast<int>(hits_.size());
        hits_.push_back({cleanBtn, HitKind::DupCleanSelected, -1, -1});
        DrawButton(cleanBtn, cleanLbl.c_str(), true, false, hoveredHit_ == ci, fmtBadge_);
        rightX = cleanBtn.left - 8.0f;

        std::wstring clrLbl = sysclean::i18n::Text(L"取消全选");
        float clrw = measureBtn(clrLbl, 76.0f, 140.0f);
        D2D1_RECT_F clrBtn = D2D1::RectF(rightX - clrw, tb.top + 11.0f, rightX, tb.bottom - 11.0f);
        int cli = static_cast<int>(hits_.size());
        hits_.push_back({clrBtn, HitKind::SpaceDupClearSelection, -1, -1});
        DrawButton(clrBtn, clrLbl.c_str(), false, false, hoveredHit_ == cli, fmtBadge_);
        rightX = clrBtn.left - 10.0f;
    } else if (readOnlyMode) {
        float px = rightX;
        DrawPillBadge(px, (tb.top + tb.bottom) * 0.5f, sysclean::i18n::Text(L"只读预览 · 未验证内容"),
                      palette_.moderate, palette_.moderateSoft, false);
        rightX = px - 8.0f;
    }

    DrawTextLine(sysclean::i18n::Text(readOnlyMode ? L"大文件与同大小候选（只读）" : L"大文件与内容已验证重复文件"),
                 D2D1::RectF(left + padX, tb.top, rightX, tb.bottom), fmtTitle_, palette_.textPrimary);

    D2D1_RECT_F view = D2D1::RectF(left, tb.bottom, w, bottom);
    rt_->PushAxisAlignedClip(view, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    const float viewW = w - padX * 2.0f - 8.0f;
    const float startY = view.top + 14.0f;
    float y = startY - dupScrollOffset_;

    // Recycling progress card
    if (dupRecycling_) {
        D2D1_RECT_F card = D2D1::RectF(left + padX, view.top + 18.0f, left + padX + viewW, view.top + 146.0f);
        FillRounded(card, 8.0f, palette_.cardBg);
        StrokeRounded(card, 8.0f, palette_.border, 1.0f);
        const wchar_t* cancelLbl = sysclean::i18n::Text(L"取消回收");
        float cw = measureBtn(cancelLbl, 108.0f, 180.0f);
        D2D1_RECT_F cancelBtn = D2D1::RectF(card.right - 18.0f - cw, card.top + 14.0f, card.right - 18.0f, card.top + 46.0f);
        int ci = static_cast<int>(hits_.size());
        hits_.push_back({cancelBtn, HitKind::DupCancelScan, -1, -1});
        DrawButton(cancelBtn, cancelLbl, true, true, hoveredHit_ == ci, fmtBadge_);
        DrawTextLine(sysclean::i18n::Text(L"正在将选中的重复文件移入回收站..."),
                     D2D1::RectF(card.left + 18.0f, card.top + 16.0f, cancelBtn.left - 12.0f, card.top + 44.0f),
                     fmtTitle_, palette_.textPrimary);
        D2D1_RECT_F track = D2D1::RectF(card.left + 18.0f, card.top + 56.0f, card.right - 18.0f, card.top + 64.0f);
        FillRounded(track, 4.0f, palette_.trackBg);
        float tw = track.right - track.left;
        float barW = std::max(60.0f, tw * 0.28f);
        float offset = std::fmod(animPhase_ * 140.0f, std::max(40.0f, tw - barW));
        FillRounded(D2D1::RectF(track.left + offset, track.top, track.left + offset + barW, track.bottom), 4.0f, palette_.accent);
        std::wstring info = sysclean::i18n::Text(L"已选中 ") + FormatCount(selC) + sysclean::i18n::Text(L" 项") + L" · " + FormatBytes(selB);
        DrawTextLine(info, D2D1::RectF(card.left + 18.0f, card.top + 80.0f, card.right - 18.0f, card.top + 106.0f),
                     fmtBody_, palette_.textSecondary);
        dupContentHeight_ = 0.0f;
        rt_->PopAxisAlignedClip();
        return;
    }

    // Scanning progress card
    if (dupScanning_) {
        DupScanProgress progress;
        { std::lock_guard<std::mutex> lock(dupProgressMutex_); progress = dupProgress_; }
        D2D1_RECT_F card = D2D1::RectF(left + padX, view.top + 18.0f, left + padX + viewW, view.top + 146.0f);
        FillRounded(card, 8.0f, palette_.cardBg);
        StrokeRounded(card, 8.0f, palette_.border, 1.0f);
        DrawTextLine(sysclean::i18n::Diagnostic(progress.stage),
                     D2D1::RectF(card.left + 18.0f, card.top + 16.0f, card.right - 18.0f, card.top + 42.0f), fmtTitle_, palette_.textPrimary);
        D2D1_RECT_F track = D2D1::RectF(card.left + 18.0f, card.top + 52.0f, card.right - 18.0f, card.top + 60.0f);
        FillRounded(track, 4.0f, palette_.trackBg);
        float tw = track.right - track.left;
        if (progress.progress01 > 0.01) {
            FillRounded(D2D1::RectF(track.left, track.top, track.left + tw * static_cast<float>(std::clamp(progress.progress01, 0.02, 1.0)), track.bottom), 4.0f, palette_.accent);
        } else {
            float barW = std::max(60.0f, tw * 0.28f);
            float offset = std::fmod(animPhase_ * 140.0f, std::max(40.0f, tw - barW));
            FillRounded(D2D1::RectF(track.left + offset, track.top, track.left + offset + barW, track.bottom), 4.0f, palette_.accent);
        }
        std::wstring stats = sysclean::i18n::Text(L"已扫描文件: ") + FormatCount(static_cast<size_t>(progress.filesScanned)) +
                             L" · " + sysclean::i18n::Text(L"候选文件: ") + FormatCount(static_cast<size_t>(progress.candidateFiles)) +
                             L" · " + sysclean::i18n::Text(L"已哈希: ") + FormatCount(static_cast<size_t>(progress.hashedFiles));
        DrawTextLine(stats, D2D1::RectF(card.left + 18.0f, card.top + 72.0f, card.right - 18.0f, card.top + 96.0f), fmtBody_, palette_.textSecondary);
        DrawTextLine(progress.currentPath, D2D1::RectF(card.left + 18.0f, card.top + 100.0f, card.right - 18.0f, card.top + 124.0f), fmtMono_, palette_.textMuted);
        dupContentHeight_ = 0.0f;
        rt_->PopAxisAlignedClip();
        return;
    }

    // Responsive Coverage & Safety Card
    if (!dupReport_.rootPath.empty()) {
        const auto& r = dupReport_;
        const int cols = (viewW >= 820.0f) ? 3 : 2;
        const float colW = (viewW - 24.0f) / static_cast<float>(cols);
        const float covH = (cols == 3) ? 128.0f : 168.0f;
        D2D1_RECT_F cov = D2D1::RectF(left + padX, y, left + padX + viewW, y + covH);
        if (cov.bottom >= view.top && cov.top <= view.bottom) {
            FillRounded(cov, 8.0f, palette_.cardBg);
            StrokeRounded(cov, 8.0f, palette_.border, 1.0f);

            const wchar_t* stText = sysclean::i18n::Text(r.cancelled ? L"已取消" : (r.complete ? L"完整" : L"不完整"));
            Color stFg = r.complete ? palette_.safe : (r.cancelled ? palette_.deep : palette_.moderate);
            Color stBg = r.complete ? palette_.safeSoft : (r.cancelled ? palette_.deepSoft : palette_.moderateSoft);
            float px = cov.right - 12.0f;
            DrawPillBadge(px, cov.top + 20.0f, stText, stFg, stBg, false);
            if (r.truncated || r.largeResultsLimited || r.groupsLimited) {
                DrawPillBadge(px, cov.top + 20.0f, sysclean::i18n::Text(L"受上限限制"), palette_.moderate, palette_.moderateSoft, false);
            }
            DrawTextLine(std::wstring(sysclean::i18n::Text(L"扫描范围: ")) + r.rootPath,
                         D2D1::RectF(cov.left + 12.0f, cov.top + 9.0f, px - 8.0f, cov.top + 31.0f), fmtMono_, palette_.textPrimary);

            std::vector<std::wstring> metrics = {
                std::wstring(sysclean::i18n::Text(L"已访问目录: ")) + std::to_wstring(r.directoriesScanned),
                std::wstring(sysclean::i18n::Text(L"权限拒绝: ")) + std::to_wstring(r.permissionErrors),
                std::wstring(sysclean::i18n::Text(L"扫描错误: ")) + std::to_wstring(r.scanErrors),
                std::wstring(sysclean::i18n::Text(L"重解析或云占位跳过: ")) + std::to_wstring(r.reparseOrCloudSkipped),
                std::wstring(sysclean::i18n::Text(L"跨卷跳过: ")) + std::to_wstring(r.crossVolumeSkipped),
                std::wstring(sysclean::i18n::Text(L"深度限制跳过: ")) + std::to_wstring(r.depthSkipped),
                std::wstring(sysclean::i18n::Text(L"读取内容文件数: ")) + std::to_wstring(r.contentFilesRead),
                std::wstring(sysclean::i18n::Text(L"内容读取错误: ")) + std::to_wstring(r.contentReadErrors),
                std::wstring(sysclean::i18n::Text(L"硬链接跳过: ")) + std::to_wstring(r.hardlinksSkipped),
            };
            float my = cov.top + 38.0f;
            for (size_t i = 0; i < metrics.size(); ++i) {
                int c = static_cast<int>(i) % cols;
                int row = static_cast<int>(i) / cols;
                DrawTextLine(metrics[i],
                             D2D1::RectF(cov.left + 12.0f + c * colW, my + row * 20.0f,
                                         cov.left + 12.0f + (c + 1) * colW - 8.0f, my + (row + 1) * 20.0f),
                             fmtCaption_, palette_.textSecondary);
            }
            const wchar_t* safetyNote = r.cancelled
                                            ? sysclean::i18n::Text(L"已取消扫描，以下仅显示已采集的部分结果（只读）。")
                                            : (!r.complete
                                                   ? sysclean::i18n::Text(L"扫描覆盖不完整，当前结果仅供只读查看。")
                                                   : (r.metadataOnly
                                                          ? sysclean::i18n::Text(L"未验证同大小候选禁止勾选、回收或计为可释放空间。")
                                                          : sysclean::i18n::Text(L"仅限已验证且未受保护的重复副本；移入回收站后需清空才会实际释放空间。")));
            DrawTextLine(safetyNote,
                         D2D1::RectF(cov.left + 12.0f, cov.bottom - 26.0f, cov.right - 12.0f, cov.bottom - 6.0f),
                         fmtCaption_, (!r.complete || r.metadataOnly) ? palette_.moderate : palette_.textMuted);
        }
        y += covH + 12.0f;
    }

    // Same-size candidates / Verified duplicate groups
    for (size_t gi = 0; dupViewCandidates_ && gi < dupReport_.duplicateGroups.size(); ++gi) {
        const auto& g = dupReport_.duplicateGroups[gi];
        const float groupH = 38.0f + static_cast<float>(g.files.size()) * 36.0f + 8.0f;
        D2D1_RECT_F card = D2D1::RectF(left + padX, y, left + padX + viewW, y + groupH);
        if (card.bottom >= view.top - 16.0f && card.top <= view.bottom + 16.0f) {
            FillRounded(card, 8.0f, palette_.cardBg);
            StrokeRounded(card, 8.0f, palette_.border, 1.0f);

            std::wstring hdr = std::wstring(sysclean::i18n::Text(g.contentVerified ? L"已验证重复组 #" : L"同大小候选组 #")) +
                               std::to_wstring(gi + 1) + L" · " + sysclean::i18n::Text(L"单文件 ") +
                               FormatBytes(g.fileSizeBytes) + L" (" + std::to_wstring(g.files.size()) + sysclean::i18n::Text(L" 份)");
            if (g.contentVerified) {
                std::wstring shortSha = g.sha256Hex.size() >= 16
                                            ? Utf8ToWide(g.sha256Hex.substr(0, 12) + "..." + g.sha256Hex.substr(g.sha256Hex.size() - 4))
                                            : Utf8ToWide(g.sha256Hex);
                hdr += L" | SHA-256: " + shortSha + L" · " + sysclean::i18n::Text(L"重复副本逻辑大小: ") + FormatBytes(g.WastedBytes());
            } else {
                hdr += L" · " + std::wstring(sysclean::i18n::Text(L"未验证内容，禁止清理"));
            }
            DrawTextLine(hdr, D2D1::RectF(card.left + 14.0f, card.top + 8.0f, card.right - 14.0f, card.top + 30.0f),
                         fmtBodyBold_, g.contentVerified ? palette_.accent : palette_.moderate);

            float iy = card.top + 38.0f;
            const float guideTop = iy;
            size_t first = static_cast<size_t>(std::max(0.0f, (view.top - iy) / 36.0f));
            iy += first * 36.0f;
            float guideBot = iy;
            for (size_t fi = first; fi < g.files.size() && iy < view.bottom; ++fi) {
                const auto& f = g.files[fi];
                D2D1_RECT_F row = D2D1::RectF(card.left + 28.0f, iy, card.right - 10.0f, iy + 32.0f);
                D2D1_RECT_F cb = D2D1::RectF(row.left + 6.0f, row.top + 7.0f, row.left + 24.0f, row.top + 25.0f);

                const bool selectAllowed = !dupBusy && !dupReport_.metadataOnly && dupReport_.complete &&
                                           dupReport_.policyAvailable && g.contentVerified &&
                                           !f.isOriginal && !f.isProgramAsset && !f.cleanupProtected;
                int ti = -1;
                if (selectAllowed) {
                    ti = PushClippedHit(row, view, HitKind::DupToggleItem, static_cast<int>(gi), static_cast<int>(fi));
                }

                FillRounded(row, 5.0f, (selectAllowed && ti >= 0 && hoveredHit_ == ti) ? palette_.itemRowHoverBg : palette_.itemRowBg);
                DrawCheckbox(cb, (selectAllowed && f.selected) ? 2 : 0, !selectAllowed, selectAllowed && ti >= 0 && hoveredHit_ == ti);

                const bool canOpen = space_ui::IsPotentialLocalPath(f.path);
                float rightEnd = row.right - 8.0f;
                if (canOpen) {
                    D2D1_RECT_F op = D2D1::RectF(rightEnd - 24.0f, row.top + 4.0f, rightEnd, row.bottom - 4.0f);
                    int oi = PushClippedHit(op, view, HitKind::SpaceDupOpenPath, static_cast<int>(gi), static_cast<int>(fi));
                    DrawTextLine(L"↗", op, fmtCenterBtn_, oi >= 0 && hoveredHit_ == oi ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
                    rightEnd = op.left - 6.0f;
                }
                D2D1_RECT_F cp = D2D1::RectF(rightEnd - 44.0f, row.top + 4.0f, rightEnd, row.bottom - 4.0f);
                int cpi = PushClippedHit(cp, view, HitKind::SpaceDupCopyPath, static_cast<int>(gi), static_cast<int>(fi));
                DrawTextLine(sysclean::i18n::Text(L"复制"), cp, fmtCaption_, cpi >= 0 && hoveredHit_ == cpi ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
                rightEnd = cp.left - 8.0f;

                std::wstring tag = sysclean::i18n::Text(!g.contentVerified ? L"未验证（只读）"
                                                        : f.isOriginal ? L"原始保留"
                                                        : (f.isProgramAsset || f.cleanupProtected) ? L"受保护（只读）"
                                                        : !selectAllowed ? L"只读" : L"重复副本");
                float tagW = std::min(126.0f, std::max(84.0f, space_ui::MeasureTextW(dwriteFactory_, fmtCaption_, tag, 140.0f) + 6.0f));
                Color tagCol = f.isOriginal ? palette_.safe : ((f.isProgramAsset || f.cleanupProtected) ? palette_.deep : palette_.moderate);
                DrawTextLine(tag, D2D1::RectF(rightEnd - tagW, row.top, rightEnd, row.bottom),
                             fmtCaption_, tagCol, DWRITE_TEXT_ALIGNMENT_TRAILING);

                DrawTextLine(f.path, D2D1::RectF(cb.right + 10.0f, row.top, rightEnd - tagW - 10.0f, row.bottom), fmtMono_, palette_.textPrimary);
                guideBot = std::max(guideBot, row.bottom - 2.0f);
                iy += 36.0f;
            }
            if (guideBot > guideTop) {
                brush_->SetColor(palette_.divider.ToD2D());
                rt_->DrawLine(D2D1::Point2F(card.left + 18.0f, guideTop),
                              D2D1::Point2F(card.left + 18.0f, guideBot), brush_, 1.5f);
            }
        }
        y += groupH + 10.0f;
    }

    // Large files tab (table header + virtualized rows + open/copy)
    if (!dupViewCandidates_ && !dupReport_.topLargeFiles.empty()) {
        DrawTextLine(sysclean::i18n::Text(L"当前视图仅显示 ≥ 阈值的最大文件，逻辑大小不等于实际磁盘占用。"),
                     D2D1::RectF(left + padX, y, left + padX + viewW, y + 22.0f), fmtCaption_, palette_.textMuted);
        y += 28.0f;

        const bool showDate = (viewW >= 740.0f);
        const float colSizeW = 96.0f;
        const float colDateW = showDate ? 136.0f : 0.0f;
        const float colActW = 78.0f;

        D2D1_RECT_F th = D2D1::RectF(left + padX, y, left + padX + viewW, y + 32.0f);
        if (th.bottom >= view.top && th.top <= view.bottom) {
            FillRounded(th, 6.0f, palette_.headerBg);
            DrawTextLine(sysclean::i18n::Text(L"路径"),
                         D2D1::RectF(th.left + 12.0f, th.top, th.right - colActW - colSizeW - colDateW - 20.0f, th.bottom), fmtCaption_, palette_.textMuted);
            if (showDate) {
                DrawTextLine(sysclean::i18n::Text(L"修改时间"),
                             D2D1::RectF(th.right - colActW - colSizeW - colDateW - 12.0f, th.top, th.right - colActW - colSizeW - 12.0f, th.bottom),
                             fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
            }
            DrawTextLine(sysclean::i18n::Text(L"大小"),
                         D2D1::RectF(th.right - colActW - colSizeW - 8.0f, th.top, th.right - colActW - 8.0f, th.bottom),
                         fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
        }
        y += 36.0f;

        const size_t maxLarge = dupReport_.topLargeFiles.size();
        const size_t firstIdx = static_cast<size_t>(std::max(0.0f, (view.top - y) / 38.0f));
        y += static_cast<float>(firstIdx) * 38.0f;
        for (size_t li = firstIdx; li < maxLarge; ++li) {
            if (y > view.bottom + 16.0f) {
                y += static_cast<float>(maxLarge - li) * 38.0f;
                break;
            }
            const auto& lf = dupReport_.topLargeFiles[li];
            D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + viewW, y + 34.0f);
            int ri = PushClippedHit(row, view, HitKind::SpaceDupSelectLarge, static_cast<int>(li), -1);
            bool sel = (dupSelectedLargeIdx_ == static_cast<int>(li));
            FillRounded(row, 6.0f, sel ? palette_.cardActiveBg : (ri >= 0 && hoveredHit_ == ri ? palette_.cardHoverBg : palette_.cardBg));
            StrokeRounded(row, 6.0f, palette_.border, 0.8f);

            const bool canOpen = space_ui::IsPotentialLocalPath(lf.path);
            float rightEnd = row.right - 8.0f;
            if (canOpen) {
                D2D1_RECT_F op = D2D1::RectF(rightEnd - 24.0f, row.top + 5.0f, rightEnd, row.bottom - 5.0f);
                int oi = PushClippedHit(op, view, HitKind::SpaceDupOpenPath, -1, static_cast<int>(li));
                DrawTextLine(L"↗", op, fmtCenterBtn_, oi >= 0 && hoveredHit_ == oi ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
                rightEnd = op.left - 4.0f;
            }
            D2D1_RECT_F cp = D2D1::RectF(rightEnd - 44.0f, row.top + 5.0f, rightEnd, row.bottom - 5.0f);
            int cpi = PushClippedHit(cp, view, HitKind::SpaceDupCopyPath, -1, static_cast<int>(li));
            DrawTextLine(sysclean::i18n::Text(L"复制"), cp, fmtCaption_, cpi >= 0 && hoveredHit_ == cpi ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);

            DrawTextLine(FormatBytes(lf.sizeBytes),
                         D2D1::RectF(row.right - colActW - colSizeW - 8.0f, row.top, row.right - colActW - 8.0f, row.bottom),
                         fmtRightBody_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_TRAILING);
            if (showDate) {
                DrawTextLine(space_ui::FormatDupFileTime(lf.lastModifiedUnix),
                             D2D1::RectF(row.right - colActW - colSizeW - colDateW - 12.0f, row.top, row.right - colActW - colSizeW - 12.0f, row.bottom),
                             fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
            }
            DrawTextLine(lf.path, D2D1::RectF(row.left + 12.0f, row.top, row.right - colActW - colSizeW - colDateW - 18.0f, row.bottom),
                         fmtMono_, palette_.textPrimary);
            y += 38.0f;
        }
    }

    // Empty states (Section 07 distinctions)
    const bool viewEmpty = dupViewCandidates_ ? dupReport_.duplicateGroups.empty() : dupReport_.topLargeFiles.empty();
    if (viewEmpty) {
        const wchar_t* msg = dupReport_.rootPath.empty()
                                 ? sysclean::i18n::Text(L"未开始扫描；默认仅扫描元数据，不会读取文件内容。")
                                 : (dupReport_.cancelled
                                        ? sysclean::i18n::Text(L"扫描已取消，结果不完整。")
                                        : sysclean::i18n::Text(dupViewCandidates_
                                                                   ? L"当前范围未发现同大小候选或重复组。"
                                                                   : L"当前目录无匹配的大文件。"));
        DrawTextLine(msg, D2D1::RectF(view.left + 20.0f, view.top + 150.0f, view.right - 20.0f, view.top + 190.0f),
                     fmtTitle_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
    }

    dupContentHeight_ = (y + dupScrollOffset_) - startY;

    // Slim scrollbar thumb
    float viewH = view.bottom - view.top;
    if (dupContentHeight_ > viewH) {
        float ratio = viewH / dupContentHeight_;
        float thumbH = std::max(32.0f, viewH * ratio);
        float maxScroll = dupContentHeight_ - viewH + 28.0f;
        float posRatio = maxScroll > 0.0f ? (dupScrollOffset_ / maxScroll) : 0.0f;
        float ty = view.top + (viewH - thumbH) * std::clamp(posRatio, 0.0f, 1.0f);
        FillRounded(D2D1::RectF(w - 10.0f, ty + 2.0f, w - 4.0f, ty + thumbH - 2.0f), 3.0f, palette_.scrollThumb);
    }

    rt_->PopAxisAlignedClip();
}
