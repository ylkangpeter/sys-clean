constexpr uint64_t kEpochDiff100ns = 116444736000000000ULL;
constexpr uint64_t kSecondsPerHour = 3600ULL;
constexpr uint64_t kSecondsPerDay = 86400ULL;

// ---------- Numeric Safety Helpers ----------

uint64_t SaturatingAddU64(uint64_t a, uint64_t b) {
    constexpr uint64_t kMax = (std::numeric_limits<uint64_t>::max)();
    return (a > kMax - b) ? kMax : (a + b);
}

uint32_t SaturatingAddU32(uint32_t a, uint32_t b) {
    constexpr uint32_t kMax = (std::numeric_limits<uint32_t>::max)();
    return (a > kMax - b) ? kMax : (a + b);
}

int64_t SafeSignedDelta(uint64_t oldBytes, uint64_t newBytes) {
    constexpr uint64_t kMaxI64 = static_cast<uint64_t>((std::numeric_limits<int64_t>::max)());
    if (newBytes >= oldBytes) {
        uint64_t diff = newBytes - oldBytes;
        return diff > kMaxI64 ? (std::numeric_limits<int64_t>::max)() : static_cast<int64_t>(diff);
    }
    uint64_t diff = oldBytes - newBytes;
    if (diff > kMaxI64) {
        return (std::numeric_limits<int64_t>::min)() + 1;
    }
    return -static_cast<int64_t>(diff);
}

uint64_t AbsMagnitude(int64_t v) {
    if (v >= 0) return static_cast<uint64_t>(v);
    if (v == (std::numeric_limits<int64_t>::min)()) {
        return static_cast<uint64_t>((std::numeric_limits<int64_t>::max)()) + 1ULL;
    }
    return static_cast<uint64_t>(-v);
}

std::wstring FormatPercent(double pct) {
    wchar_t buf[32] = {};
    swprintf(buf, 32, L"%.1f%%", pct);
    return buf;
}

std::wstring FormatSpanFriendly(int64_t seconds) {
    uint64_t mag = AbsMagnitude(seconds);
    wchar_t buf[64] = {};
    if (mag >= kSecondsPerDay) {
        double days = static_cast<double>(mag) / static_cast<double>(kSecondsPerDay);
        swprintf(buf, 64, sysclean::i18n::Text(L"%.1f 天"), days);
    } else if (mag >= kSecondsPerHour) {
        double hours = static_cast<double>(mag) / static_cast<double>(kSecondsPerHour);
        swprintf(buf, 64, sysclean::i18n::Text(L"%.1f 小时"), hours);
    } else {
        uint64_t mins = mag / 60ULL;
        swprintf(buf, 64, sysclean::i18n::Text(L"%llu 分钟"), static_cast<unsigned long long>(mins));
    }
    return buf;
}

bool UnixToLocalSystemTime(uint64_t unixSec, SYSTEMTIME& outSt) {
    if (unixSec == 0) return false;
    constexpr uint64_t kMaxUnix = ((std::numeric_limits<uint64_t>::max)() - kEpochDiff100ns) / 10000000ULL;
    if (unixSec > kMaxUnix) return false;
    ULARGE_INTEGER uli = {};
    uli.QuadPart = unixSec * 10000000ULL + kEpochDiff100ns;
    FILETIME ftUtc = {uli.LowPart, uli.HighPart};
    FILETIME ftLocal = {};
    if (!FileTimeToLocalFileTime(&ftUtc, &ftLocal)) return false;
    return FileTimeToSystemTime(&ftLocal, &outSt) != FALSE;
}

std::wstring BuildNormalizedRootKey(const std::wstring& path) {
    return util::CanonicalKey(NormalizeSnapshotRootPath(path));
}

bool ContainsPathSubpath(std::wstring_view lowerPath, std::wstring_view sub) {
    if (sub.empty() || lowerPath.size() < sub.size()) return false;
    size_t pos = 0;
    while ((pos = lowerPath.find(sub, pos)) != std::wstring_view::npos) {
        bool leftOk = (pos == 0 || lowerPath[pos - 1] == L'\\' || lowerPath[pos - 1] == L'/');
        size_t end = pos + sub.size();
        bool rightOk = (end == lowerPath.size() || lowerPath[end] == L'\\' || lowerPath[end] == L'/');
        if (leftOk && rightOk) return true;
        pos += 1;
    }
    return false;
}

bool HasAnySubpath(std::wstring_view lowerPath, std::initializer_list<std::wstring_view> subs) {
    for (auto s : subs) {
        if (ContainsPathSubpath(lowerPath, s)) return true;
    }
    return false;
}

bool HasAnySuffix(std::wstring_view lowerPath, std::initializer_list<std::wstring_view> suffixes) {
    for (auto s : suffixes) {
        if (util::EndsWithI(lowerPath, s)) return true;
    }
    return false;
}

// ---------- Squarified Treemap Core ----------

struct LayoutCandidate {
    uint32_t nodeIdx = kInvalidNode;
    VisualItemKind kind = VisualItemKind::Directory;
    VisualFileCategory fileCategory = VisualFileCategory::Unknown;
    DiffStatus diffStatus = DiffStatus::Same;
    bool navigable = false;
    bool isGrouped = false;
    uint32_t groupedMemberCount = 0;
    uint64_t bytes = 0;
    uint64_t oldBytes = 0;
    int64_t deltaBytes = 0;
    uint32_t fileCount = 0;
    std::wstring label;
    std::wstring sortKey;
    std::wstring fullPath;
    std::wstring customTooltip;
};

double WorstAspectRatio(double rowSum, double rowMin, double rowMax,
                        double remVal, double rw, double rh, double shortSide) {
    if (rowSum <= 0.0 || rowMin <= 0.0 || rowMax <= 0.0 ||
        remVal <= 0.0 || rw <= 0.0 || rh <= 0.0 || shortSide <= 0.0) {
        return std::numeric_limits<double>::infinity();
    }
    double rowFrac = rowSum / remVal;
    double rowArea = rowFrac * rw * rh;
    double thickness = rowArea / shortSide;
    if (thickness <= 0.0) return std::numeric_limits<double>::infinity();

    double oMin = (rowMin / rowSum) * shortSide;
    double oMax = (rowMax / rowSum) * shortSide;
    if (oMin <= 0.0 || oMax <= 0.0) return std::numeric_limits<double>::infinity();

    double rMin = std::max(thickness / oMin, oMin / thickness);
    double rMax = std::max(thickness / oMax, oMax / thickness);
    return std::max(rMin, rMax);
}

float SafeSpan(float start, float end) {
    if (end <= start) return 0.0f;
    float sz = end - start;
    while (sz > 0.0f && (start + sz) > end) {
        sz = std::nextafterf(sz, 0.0f);
    }
    return sz;
}

void SquarifyItems(std::vector<TreemapItem>& items, float width, float height) {
    const size_t n = items.size();
    if (n == 0 || width <= 0.0f || height <= 0.0f) return;

    double remVal = 0.0;
    for (const auto& it : items) {
        remVal += static_cast<double>(it.bytes);
    }
    if (remVal <= 0.0) return;

    double rx = 0.0;
    double ry = 0.0;
    double rw = static_cast<double>(width);
    double rh = static_cast<double>(height);
    float fRx = 0.0f;
    float fRy = 0.0f;
    const float fLimitX = width;
    const float fLimitY = height;

    size_t idx = 0;
    while (idx < n && remVal > 0.0) {
        double shortSide = std::min(rw, rh);
        if (shortSide <= 0.0) break;
        bool horizontalStrip = (rw >= rh); // Strip occupies width stripT, items stack vertically along rh

        double rowSum = static_cast<double>(items[idx].bytes);
        double rowMin = rowSum;
        double rowMax = rowSum;
        size_t rowEnd = idx + 1;

        while (rowEnd < n) {
            double nextVal = static_cast<double>(items[rowEnd].bytes);
            if (nextVal <= 0.0) {
                ++rowEnd;
                continue;
            }
            double curWorst = WorstAspectRatio(rowSum, rowMin, rowMax, remVal, rw, rh, shortSide);
            double newSum = rowSum + nextVal;
            double newMin = std::min(rowMin, nextVal);
            double newMax = std::max(rowMax, nextVal);
            double newWorst = WorstAspectRatio(newSum, newMin, newMax, remVal, rw, rh, shortSide);
            if (newWorst <= curWorst) {
                rowSum = newSum;
                rowMin = newMin;
                rowMax = newMax;
                ++rowEnd;
            } else {
                break;
            }
        }

        bool isLastStrip = (rowEnd >= n);
        double rowFrac = std::clamp(rowSum / remVal, 0.0, 1.0);

        if (horizontalStrip) {
            double dStripW = isLastStrip ? rw : (rw * rowFrac);
            float fStripEnd = isLastStrip ? fLimitX : std::clamp(static_cast<float>(rx + dStripW), fRx, fLimitX);
            float fStripW = SafeSpan(fRx, fStripEnd);

            double dCurY = ry;
            double dAccumVal = 0.0;
            float fCurY = fRy;
            for (size_t k = idx; k < rowEnd; ++k) {
                bool isLastItem = (k + 1 == rowEnd);
                dAccumVal += static_cast<double>(items[k].bytes);
                double dNextY = isLastItem ? (ry + rh) : (dCurY + rh * (dAccumVal / rowSum));
                float fNextY = isLastItem ? fLimitY : std::clamp(static_cast<float>(dNextY), fCurY, fLimitY);
                float fItemH = SafeSpan(fCurY, fNextY);
                items[k].rect = {fRx, fCurY, fStripW, fItemH};
                fCurY = fCurY + fItemH;
            }

            rx += dStripW;
            rw = std::max(0.0, static_cast<double>(fLimitX) - rx);
            fRx = fRx + fStripW;
        } else {
            double dStripH = isLastStrip ? rh : (rh * rowFrac);
            float fStripEnd = isLastStrip ? fLimitY : std::clamp(static_cast<float>(ry + dStripH), fRy, fLimitY);
            float fStripH = SafeSpan(fRy, fStripEnd);

            double dCurX = rx;
            double dAccumVal = 0.0;
            float fCurX = fRx;
            for (size_t k = idx; k < rowEnd; ++k) {
                bool isLastItem = (k + 1 == rowEnd);
                dAccumVal += static_cast<double>(items[k].bytes);
                double dNextX = isLastItem ? (rx + rw) : (dCurX + rw * (dAccumVal / rowSum));
                float fNextX = isLastItem ? fLimitX : std::clamp(static_cast<float>(dNextX), fCurX, fLimitX);
                float fItemW = SafeSpan(fCurX, fNextX);
                items[k].rect = {fCurX, fRy, fItemW, fStripH};
                fCurX = fCurX + fItemW;
            }

            ry += dStripH;
            rh = std::max(0.0, static_cast<double>(fLimitY) - ry);
            fRy = fRy + fStripH;
        }

        remVal = std::max(0.0, remVal - rowSum);
        idx = rowEnd;
    }
}

std::wstring BuildItemTooltip(const TreemapItem& item, bool showDiff) {
    std::wstring tip;
    tip.reserve(192);
    tip += item.label;
    tip += sysclean::i18n::Text(L"\n类型: ");
    if (item.kind == VisualItemKind::File) {
        tip += FileCategoryLabel(item.fileCategory);
    } else {
        tip += VisualItemKindLabel(item.kind);
    }
    tip += sysclean::i18n::Text(L"\n大小: ") + util::FormatBytes(item.bytes) + L" (" + FormatPercent(item.shareRatio * 100.0) + L")";
    if (item.fileCount > 0) {
        tip += sysclean::i18n::Text(L"\n文件数: ") + std::to_wstring(item.fileCount);
    }
    if (item.isGrouped && item.groupedMemberCount > 0) {
        tip += sysclean::i18n::Text(L"\n合并项数: ") + std::to_wstring(item.groupedMemberCount);
    }
    if (showDiff) {
        tip += sysclean::i18n::Text(L"\n较基线: ") + FormatSignedBytes(item.deltaBytes);
        if (item.diffStatus == DiffStatus::Added) tip += sysclean::i18n::Text(L" (新增)");
        else if (item.diffStatus == DiffStatus::Grew) tip += sysclean::i18n::Text(L" (增长)");
        else if (item.diffStatus == DiffStatus::Shrank) tip += sysclean::i18n::Text(L" (减少)");
    }
    if (!item.fullPath.empty()) {
        tip += sysclean::i18n::Text(L"\n路径: ") + item.fullPath;
    }
    if (item.navigable) {
        tip += sysclean::i18n::Text(L"\n提示: 双击进入下级目录");
    }
    return tip;
}

TreemapLayout FinalizeTreemapLayout(
    TreemapLayout layout,
    std::vector<LayoutCandidate>& candidates,
    const TreemapOptions& opts,
    bool showDiff) {
    const uint64_t totalBytes = layout.totalBytes;
    if (totalBytes == 0 || opts.width <= 0.0f || opts.height <= 0.0f) {
        layout.items.clear();
        return layout;
    }

    // Account for any gap between parent.totalBytes and sum of direct candidates
    uint64_t candidateSum = 0;
    for (const auto& c : candidates) {
        candidateSum = SaturatingAddU64(candidateSum, c.bytes);
    }
    if (totalBytes > candidateSum) {
        layout.unaccountedBytes = totalBytes - candidateSum;
    }

    // Remove zero-byte candidates
    candidates.erase(
        std::remove_if(candidates.begin(), candidates.end(),
                       [](const LayoutCandidate& c) { return c.bytes == 0; }),
        candidates.end());

    // Deterministic descending sort
    std::sort(candidates.begin(), candidates.end(), [](const LayoutCandidate& a, const LayoutCandidate& b) {
        if (a.bytes != b.bytes) return a.bytes > b.bytes;
        if (a.sortKey != b.sortKey) return a.sortKey < b.sortKey;
        return a.nodeIdx < b.nodeIdx;
    });

    const uint32_t maxRects = std::max(1u, opts.maxRectangles);
    const double canvasArea = static_cast<double>(opts.width) * static_cast<double>(opts.height);

    uint64_t otherBytes = layout.unaccountedBytes;
    uint32_t otherFiles = 0;
    uint32_t otherMembers = (layout.unaccountedBytes > 0) ? 1u : 0u;
    uint64_t otherOldBytes = 0;
    int64_t otherDeltaBytes = 0;

    auto foldIntoOther = [&](const LayoutCandidate& c) {
        otherBytes = SaturatingAddU64(otherBytes, c.bytes);
        otherFiles = SaturatingAddU32(otherFiles, c.fileCount);
        otherOldBytes = SaturatingAddU64(otherOldBytes, c.oldBytes);
        otherDeltaBytes = SafeSignedDelta(otherOldBytes, otherBytes);
        uint32_t inc = c.isGrouped ? std::max(1u, c.groupedMemberCount) : 1u;
        otherMembers = SaturatingAddU32(otherMembers, inc);
    };

    // Group tiny items whose ideal pixel area falls below minRectAreaPx
    std::vector<LayoutCandidate> kept;
    kept.reserve(candidates.size());
    std::vector<LayoutCandidate> tinyPool;
    for (auto& c : candidates) {
        double idealArea = (static_cast<double>(c.bytes) / static_cast<double>(totalBytes)) * canvasArea;
        if (opts.minRectAreaPx > 0.0f && idealArea < static_cast<double>(opts.minRectAreaPx)) {
            tinyPool.push_back(std::move(c));
        } else {
            kept.push_back(std::move(c));
        }
    }

    if (tinyPool.size() == 1 && otherMembers == 0 && (kept.size() + 1 <= maxRects)) {
        // Keep lone tiny item directly to preserve its navigable ID and tooltip
        kept.push_back(std::move(tinyPool[0]));
    } else {
        for (const auto& t : tinyPool) {
            foldIntoOther(t);
        }
    }

    // Enforce hard rectangle cap while preserving 100% of bytes
    size_t reserveOther = (otherBytes > 0) ? 1 : 0;
    while (!kept.empty() && (kept.size() + reserveOther) > maxRects) {
        foldIntoOther(kept.back());
        kept.pop_back();
        reserveOther = 1;
    }

    // Populate layout.items
    layout.items.reserve(kept.size() + (otherBytes > 0 ? 1 : 0));
    for (auto& c : kept) {
        TreemapItem it;
        it.nodeIdx = c.nodeIdx;
        it.parentIdx = layout.parentNodeIdx;
        it.kind = c.kind;
        it.fileCategory = c.fileCategory;
        it.diffStatus = c.diffStatus;
        it.navigable = c.navigable;
        it.isGrouped = c.isGrouped;
        it.groupedMemberCount = c.groupedMemberCount;
        it.bytes = c.bytes;
        it.oldBytes = c.oldBytes;
        it.deltaBytes = c.deltaBytes;
        it.fileCount = c.fileCount;
        it.shareRatio = static_cast<double>(c.bytes) / static_cast<double>(totalBytes);
        it.label = std::move(c.label);
        it.fullPath = std::move(c.fullPath);
        it.tooltip = c.customTooltip.empty() ? BuildItemTooltip(it, showDiff) : std::move(c.customTooltip);
        layout.items.push_back(std::move(it));
    }

    if (otherBytes > 0) {
        layout.otherGroupedBytes = otherBytes;
        layout.otherGroupedItems = otherMembers;

        TreemapItem other;
        other.nodeIdx = kInvalidNode;
        other.parentIdx = layout.parentNodeIdx;
        other.kind = VisualItemKind::OtherGroup;
        other.fileCategory = VisualFileCategory::Unknown;
        other.navigable = false;
        other.isGrouped = true;
        other.groupedMemberCount = otherMembers;
        other.bytes = otherBytes;
        other.oldBytes = otherOldBytes;
        other.deltaBytes = otherDeltaBytes;
        if (showDiff) {
            if (otherOldBytes == 0 && otherBytes > 0) other.diffStatus = DiffStatus::Added;
            else if (otherBytes > otherOldBytes) other.diffStatus = DiffStatus::Grew;
            else if (otherBytes < otherOldBytes) other.diffStatus = DiffStatus::Shrank;
            else other.diffStatus = DiffStatus::Same;
        }
        other.fileCount = otherFiles;
        other.shareRatio = static_cast<double>(otherBytes) / static_cast<double>(totalBytes);
        if (layout.unaccountedBytes == otherBytes && otherMembers == 1) {
            other.label = sysclean::i18n::Text(L"未展开/已省略内容");
        } else {
            other.label = sysclean::i18n::Text(L"其他较小项 (") + std::to_wstring(otherMembers) + sysclean::i18n::Text(L" 项)");
        }
        other.fullPath = layout.parentPath;
        other.tooltip = BuildItemTooltip(other, showDiff);
        if (layout.unaccountedBytes > 0) {
            other.tooltip += sysclean::i18n::Text(L"\n含未展开/省略字节: ") + util::FormatBytes(layout.unaccountedBytes);
        }
        layout.items.push_back(std::move(other));
    }

    // Bruls squarified treemap requires items sorted descending by value
    std::sort(layout.items.begin(), layout.items.end(), [](const TreemapItem& a, const TreemapItem& b) {
        if (a.bytes != b.bytes) return a.bytes > b.bytes;
        if (a.label != b.label) return a.label < b.label;
        return a.nodeIdx < b.nodeIdx;
    });

    SquarifyItems(layout.items, layout.width, layout.height);
    return layout;
}

std::vector<uint32_t> BuildSnapBreadcrumbs(const SpaceSnapshot& snap, uint32_t nodeIdx) {
    std::vector<uint32_t> chain;
    if (snap.nodes.empty() || nodeIdx >= snap.nodes.size()) return chain;
    uint32_t cur = nodeIdx;
    size_t guard = 0;
    while (cur != kInvalidNode && cur < snap.nodes.size() && guard++ < snap.nodes.size()) {
        chain.push_back(cur);
        cur = snap.nodes[cur].parentIdx;
    }
    std::reverse(chain.begin(), chain.end());
    return chain;
}

// ---------- Growth Helpers ----------

bool IsDiffAncestorOf(const DiffTree& tree, uint32_t possibleAncestor, uint32_t nodeIdx) {
    uint32_t cur = nodeIdx;
    size_t guard = 0;
    while (cur != kInvalidNode && cur < tree.nodes.size() && guard++ < tree.nodes.size()) {
        if (cur == possibleAncestor) return true;
        cur = tree.nodes[cur].parentIdx;
    }
    return false;
}

uint32_t DiffNodeDepth(const DiffTree& tree, uint32_t nodeIdx) {
    uint32_t depth = 0;
    uint32_t cur = nodeIdx;
    size_t guard = 0;
    while (cur != kInvalidNode && cur < tree.nodes.size() && cur != 0 && guard++ < tree.nodes.size()) {
        ++depth;
        cur = tree.nodes[cur].parentIdx;
    }
    return depth;
}

// ---------- Synthetic Test Helpers ----------

uint32_t TestAppendString(std::string& pool, const std::string& utf8) {
    uint32_t off = static_cast<uint32_t>(pool.size());
    pool.append(utf8);
    return off;
}

uint32_t TestAddSnapNode(
    SpaceSnapshot& snap,
    uint32_t parentIdx,
    const std::wstring& name,
    bool isFile,
    uint64_t totalBytes,
    uint32_t totalFiles,
    uint64_t smallFilesBytes = 0,
    uint32_t smallFilesCount = 0) {
    SnapNode node;
    std::string utf8 = util::WideToUtf8(name);
    node.nameOffset = TestAppendString(snap.stringPool, utf8);
    node.nameLen = static_cast<uint32_t>(utf8.size());
    node.parentIdx = parentIdx;
    node.flags = isFile ? 1u : 0u;
    node.totalBytes = totalBytes;
    node.totalFiles = totalFiles;
    node.smallFilesBytes = smallFilesBytes;
    node.smallFilesCount = smallFilesCount;

    uint32_t idx = static_cast<uint32_t>(snap.nodes.size());
    snap.nodes.push_back(node);

    if (parentIdx != kInvalidNode && parentIdx < snap.nodes.size()) {
        uint32_t child = snap.nodes[parentIdx].firstChildIdx;
        if (child == kInvalidNode) {
            snap.nodes[parentIdx].firstChildIdx = idx;
        } else {
            while (snap.nodes[child].nextSiblingIdx != kInvalidNode) {
                child = snap.nodes[child].nextSiblingIdx;
            }
            snap.nodes[child].nextSiblingIdx = idx;
        }
    }
    return idx;
}

void TestRecalcBottomUp(SpaceSnapshot& snap) {
    for (size_t i = snap.nodes.size(); i-- > 0;) {
        if (snap.nodes[i].IsFile()) continue;
        uint64_t tb = snap.nodes[i].smallFilesBytes;
        uint32_t tf = snap.nodes[i].smallFilesCount;
        for (uint32_t c = snap.nodes[i].firstChildIdx; c != kInvalidNode; c = snap.nodes[c].nextSiblingIdx) {
            tb = SaturatingAddU64(tb, snap.nodes[c].totalBytes);
            tf = SaturatingAddU32(tf, snap.nodes[c].totalFiles);
        }
        snap.nodes[i].totalBytes = tb;
        snap.nodes[i].totalFiles = tf;
    }
}

bool CheckLayoutInvariants(const TreemapLayout& layout, uint64_t expectedBytes, std::string& error, const char* tag) {
    if (layout.totalBytes != expectedBytes) {
        error = std::string(tag) + ": totalBytes mismatch";
        return false;
    }
    uint64_t sumBytes = 0;
    double sumArea = 0.0;
    const double expectedArea = static_cast<double>(layout.width) * static_cast<double>(layout.height);
    for (size_t i = 0; i < layout.items.size(); ++i) {
        const auto& a = layout.items[i];
        if (!std::isfinite(a.rect.x) || !std::isfinite(a.rect.y) ||
            !std::isfinite(a.rect.w) || !std::isfinite(a.rect.h)) {
            error = std::string(tag) + ": non-finite rectangle";
            return false;
        }
        if (a.rect.x < 0.0f || a.rect.y < 0.0f ||
            a.rect.w < 0.0f || a.rect.h < 0.0f ||
            (a.rect.x + a.rect.w) > layout.width + 1e-3f ||
            (a.rect.y + a.rect.h) > layout.height + 1e-3f) {
            error = std::string(tag) + ": rectangle out of bounds";
            return false;
        }
        sumBytes = SaturatingAddU64(sumBytes, a.bytes);
        sumArea += static_cast<double>(a.rect.Area());

        for (size_t j = i + 1; j < layout.items.size(); ++j) {
            const auto& b = layout.items[j];
            bool overlapX = (a.rect.x < b.rect.x + b.rect.w) && (b.rect.x < a.rect.x + a.rect.w);
            bool overlapY = (a.rect.y < b.rect.y + b.rect.h) && (b.rect.y < a.rect.y + a.rect.h);
            if (overlapX && overlapY && a.rect.IsValid() && b.rect.IsValid()) {
                error = std::string(tag) + ": overlapping rectangles detected";
                return false;
            }
        }
    }
    if (sumBytes != expectedBytes) {
        error = std::string(tag) + ": sum(item.bytes) does not preserve expectedBytes";
        return false;
    }
    if (expectedBytes > 0 && expectedArea > 0.0) {
        double areaErr = std::fabs(sumArea - expectedArea);
        if (areaErr > std::max(1.0, expectedArea * 1e-3)) {
            error = std::string(tag) + ": total rectangle area drift too large";
            return false;
        }
    }
    return true;
}

