#include "ui/i18n.hpp"
#include "engine/visual.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cwctype>
#include <initializer_list>
#include <limits>
#include <unordered_map>
#include <unordered_set>

namespace sysclean {

namespace {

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

} // namespace

// ---------- Classification & Labels ----------

VisualFileCategory ClassifyFileExtension(std::wstring_view fileNameOrPath) {
    std::wstring ext = util::GetExtensionLower(std::wstring(fileNameOrPath));
    if (ext.empty()) return VisualFileCategory::Unknown;

    auto inSet = [&](std::initializer_list<const wchar_t*> list) {
        for (const wchar_t* s : list) {
            if (ext == s) return true;
        }
        return false;
    };

    if (inSet({L".mp4", L".mkv", L".avi", L".mov", L".wmv", L".flv", L".webm", L".m4v", L".mpg", L".mpeg"})) {
        return VisualFileCategory::Video;
    }
    if (inSet({L".mp3", L".wav", L".flac", L".aac", L".ogg", L".m4a", L".wma", L".opus"})) {
        return VisualFileCategory::Audio;
    }
    if (inSet({L".png", L".jpg", L".jpeg", L".gif", L".bmp", L".webp", L".tiff", L".tif", L".svg", L".ico", L".psd", L".heic", L".raw"})) {
        return VisualFileCategory::Image;
    }
    if (inSet({L".zip", L".7z", L".rar", L".tar", L".gz", L".bz2", L".xz", L".zst", L".cab"})) {
        return VisualFileCategory::Archive;
    }
    if (inSet({L".pdf", L".doc", L".docx", L".xls", L".xlsx", L".ppt", L".pptx", L".txt", L".md", L".csv", L".rtf", L".odt", L".epub"})) {
        return VisualFileCategory::Document;
    }
    if (inSet({L".c", L".cpp", L".cc", L".h", L".hpp", L".cs", L".java", L".py", L".js", L".ts", L".tsx", L".jsx",
               L".go", L".rs", L".json", L".xml", L".yaml", L".yml", L".toml", L".ini", L".sql", L".sh", L".ps1", L".bat", L".html", L".css"})) {
        return VisualFileCategory::Code;
    }
    if (inSet({L".exe", L".dll", L".sys", L".ocx", L".cpl", L".scr", L".lib", L".so", L".dylib", L".pdb", L".obj"})) {
        return VisualFileCategory::Executable;
    }
    if (inSet({L".vhdx", L".vhd", L".vmdk", L".vdi", L".iso", L".img", L".qcow2", L".ova", L".wim", L".esd"})) {
        return VisualFileCategory::DiskImage;
    }
    if (inSet({L".db", L".sqlite", L".sqlite3", L".mdf", L".ldf", L".ndf", L".safetensors", L".gguf", L".pt", L".pth", L".onnx", L".ckpt", L".parquet"})) {
        return VisualFileCategory::Database;
    }
    if (inSet({L".log", L".tmp", L".dmp", L".etl", L".bak", L".cache", L".old", L".chk"})) {
        return VisualFileCategory::Log;
    }
    if (inSet({L".msi", L".msix", L".appx", L".msixbundle", L".deb", L".rpm", L".whl", L".nupkg", L".apk", L".dmg"})) {
        return VisualFileCategory::Package;
    }
    return VisualFileCategory::Unknown;
}

const wchar_t* FileCategoryLabel(VisualFileCategory category) {
    switch (category) {
        case VisualFileCategory::Video:      return sysclean::i18n::Text(L"视频");
        case VisualFileCategory::Audio:      return sysclean::i18n::Text(L"音频");
        case VisualFileCategory::Image:      return sysclean::i18n::Text(L"图片");
        case VisualFileCategory::Archive:    return sysclean::i18n::Text(L"压缩包");
        case VisualFileCategory::Document:   return sysclean::i18n::Text(L"文档");
        case VisualFileCategory::Code:       return sysclean::i18n::Text(L"代码与配置");
        case VisualFileCategory::Executable: return sysclean::i18n::Text(L"程序与库");
        case VisualFileCategory::DiskImage:  return sysclean::i18n::Text(L"镜像与虚拟机");
        case VisualFileCategory::Database:   return sysclean::i18n::Text(L"数据库与模型");
        case VisualFileCategory::Log:        return sysclean::i18n::Text(L"日志与缓存");
        case VisualFileCategory::Package:    return sysclean::i18n::Text(L"安装包");
        case VisualFileCategory::Unknown:
        default:                             return sysclean::i18n::Text(L"其他/未知类型");
    }
}

const wchar_t* VisualItemKindLabel(VisualItemKind kind) {
    switch (kind) {
        case VisualItemKind::Directory:       return sysclean::i18n::Text(L"目录");
        case VisualItemKind::File:            return sysclean::i18n::Text(L"文件");
        case VisualItemKind::SmallFilesGroup: return sysclean::i18n::Text(L"零散小文件汇总");
        case VisualItemKind::OtherGroup:      return sysclean::i18n::Text(L"其他较小项合并");
        default:                              return sysclean::i18n::Text(L"未知");
    }
}

// ---------- Treemap Layout ----------

int TreemapLayout::HitTest(float px, float py) const {
    if (px < 0.0f || py < 0.0f || px >= width || py >= height) return -1;
    for (size_t i = 0; i < items.size(); ++i) {
        if (items[i].rect.Contains(px, py)) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

TreemapLayout BuildTreemapLayout(
    const SpaceSnapshot& snap,
    uint32_t parentNodeIdx,
    const TreemapOptions& opts) {
    TreemapLayout layout;
    layout.width = std::max(0.0f, opts.width);
    layout.height = std::max(0.0f, opts.height);

    if (snap.nodes.empty() || parentNodeIdx >= snap.nodes.size()) {
        return layout;
    }

    const SnapNode& parent = snap.nodes[parentNodeIdx];
    layout.parentNodeIdx = parentNodeIdx;
    layout.parentPath = snap.BuildNodeFullPath(parentNodeIdx);
    layout.totalBytes = parent.totalBytes;
    layout.smallFilesBytes = parent.smallFilesBytes;
    layout.smallFilesCount = parent.smallFilesCount;
    layout.breadcrumbs = BuildSnapBreadcrumbs(snap, parentNodeIdx);

    if (parent.IsFile() || parent.totalBytes == 0) {
        return layout;
    }

    std::vector<LayoutCandidate> candidates;
    size_t stepGuard = 0;
    for (uint32_t c = parent.firstChildIdx;
         c != kInvalidNode && c < snap.nodes.size() && stepGuard++ < snap.nodes.size();
         c = snap.nodes[c].nextSiblingIdx) {
        const SnapNode& cn = snap.nodes[c];
        if (cn.totalBytes == 0) continue;

        LayoutCandidate lc;
        lc.nodeIdx = c;
        lc.label = snap.NodeNameWide(c);
        lc.sortKey = util::ToLower(lc.label);
        lc.fullPath = util::JoinPath(layout.parentPath, lc.label);
        lc.bytes = cn.totalBytes;
        lc.fileCount = cn.totalFiles;
        if (cn.IsFile()) {
            lc.kind = VisualItemKind::File;
            lc.fileCategory = ClassifyFileExtension(lc.label);
            lc.navigable = false;
        } else {
            lc.kind = VisualItemKind::Directory;
            lc.navigable = true;
        }
        candidates.push_back(std::move(lc));
    }

    if (parent.smallFilesBytes > 0) {
        LayoutCandidate sc;
        sc.nodeIdx = kInvalidNode;
        sc.kind = VisualItemKind::SmallFilesGroup;
        sc.isGrouped = true;
        sc.groupedMemberCount = parent.smallFilesCount;
        sc.navigable = false;
        sc.bytes = parent.smallFilesBytes;
        sc.fileCount = parent.smallFilesCount;
        sc.label = sysclean::i18n::Text(L"零散小文件");
        sc.sortKey = L"~small";
        sc.fullPath = layout.parentPath;
        candidates.push_back(std::move(sc));
    }

    return FinalizeTreemapLayout(std::move(layout), candidates, opts, false);
}

TreemapLayout BuildTreemapLayout(
    const DiffTree& diff,
    uint32_t parentNodeIdx,
    const TreemapOptions& opts) {
    TreemapLayout layout;
    layout.width = std::max(0.0f, opts.width);
    layout.height = std::max(0.0f, opts.height);

    if (diff.nodes.empty() || parentNodeIdx >= diff.nodes.size()) {
        return layout;
    }

    const DiffNode& parent = diff.nodes[parentNodeIdx];
    layout.parentNodeIdx = parentNodeIdx;
    layout.parentPath = diff.BuildFullPath(parentNodeIdx);
    layout.totalBytes = parent.newBytes;
    layout.breadcrumbs = diff.BuildBreadcrumbChain(parentNodeIdx);

    if (parent.isFile || parent.isSmallFilesAggregate || parent.newBytes == 0) {
        return layout;
    }

    std::vector<LayoutCandidate> candidates;
    if (parent.children.empty() && (parent.newBytes > 0 || parent.oldBytes > 0)) {
        LayoutCandidate lc;
        lc.nodeIdx = kInvalidNode;
        lc.kind = VisualItemKind::SmallFilesGroup;
        lc.diffStatus = parent.status;
        lc.isGrouped = true;
        lc.groupedMemberCount = parent.newFiles;
        lc.navigable = false;
        lc.bytes = parent.newBytes;
        lc.oldBytes = parent.oldBytes;
        lc.deltaBytes = parent.deltaBytes;
        lc.fileCount = parent.newFiles;
        lc.label = sysclean::i18n::Text(L"零散小文件");
        lc.sortKey = L"~small";
        lc.fullPath = layout.parentPath;
        layout.smallFilesBytes = SaturatingAddU64(layout.smallFilesBytes, parent.newBytes);
        layout.smallFilesCount = SaturatingAddU32(layout.smallFilesCount, parent.newFiles);
        candidates.push_back(std::move(lc));
    } else {
        candidates.reserve(parent.children.size());

        for (uint32_t c : parent.children) {
            if (c >= diff.nodes.size()) continue;
            const DiffNode& cn = diff.nodes[c];
            if (cn.newBytes == 0) continue; // Removed nodes occupy 0 current space

            LayoutCandidate lc;
            lc.nodeIdx = cn.isSmallFilesAggregate ? kInvalidNode : c;
            lc.diffStatus = cn.status;
            lc.bytes = cn.newBytes;
            lc.oldBytes = cn.oldBytes;
            lc.deltaBytes = cn.deltaBytes;
            lc.fileCount = cn.newFiles;

            if (cn.isSmallFilesAggregate) {
                lc.kind = VisualItemKind::SmallFilesGroup;
                lc.isGrouped = true;
                lc.groupedMemberCount = cn.newFiles;
                lc.navigable = false;
                lc.label = sysclean::i18n::Text(L"零散小文件");
                lc.sortKey = L"~small";
                lc.fullPath = layout.parentPath;
                layout.smallFilesBytes = SaturatingAddU64(layout.smallFilesBytes, cn.newBytes);
                layout.smallFilesCount = SaturatingAddU32(layout.smallFilesCount, cn.newFiles);
            } else if (cn.isFile) {
                lc.kind = VisualItemKind::File;
                lc.fileCategory = ClassifyFileExtension(cn.name);
                lc.navigable = false;
                lc.label = cn.name;
                lc.sortKey = util::ToLower(cn.name);
                lc.fullPath = util::JoinPath(layout.parentPath, cn.name);
            } else {
                lc.kind = VisualItemKind::Directory;
                lc.navigable = true;
                lc.label = cn.name;
                lc.sortKey = util::ToLower(cn.name);
                lc.fullPath = util::JoinPath(layout.parentPath, cn.name);
            }
            candidates.push_back(std::move(lc));
        }
    }

    return FinalizeTreemapLayout(std::move(layout), candidates, opts, diff.hasBaseline);
}

// ---------- Subtree Top-100 Large File & Type Stats ----------

SubtreeFileStats ComputeSubtreeFileStats(
    const SpaceSnapshot& snap,
    uint32_t subtreeNodeIdx,
    size_t maxTopFiles) {
    SubtreeFileStats stats;
    stats.rootNodeIdx = subtreeNodeIdx;

    if (snap.nodes.empty() || subtreeNodeIdx >= snap.nodes.size()) {
        return stats;
    }

    stats.rootPath = snap.BuildNodeFullPath(subtreeNodeIdx);

    constexpr size_t kCatCount = static_cast<size_t>(VisualFileCategory::Package) + 1;
    std::array<uint64_t, kCatCount> catBytes = {};
    std::array<uint32_t, kCatCount> catFiles = {};

    std::vector<VisualLargeFile> allFiles;
    std::vector<uint8_t> visited(snap.nodes.size(), 0);

    struct StackFrame {
        uint32_t idx = 0;
        std::wstring relPath;
    };
    std::vector<StackFrame> stack;
    stack.push_back({subtreeNodeIdx, L""});

    while (!stack.empty()) {
        StackFrame frame = std::move(stack.back());
        stack.pop_back();

        if (frame.idx >= snap.nodes.size() || visited[frame.idx]) continue;
        visited[frame.idx] = 1;

        const SnapNode& node = snap.nodes[frame.idx];
        if (node.IsFile()) {
            std::wstring name = snap.NodeNameWide(frame.idx);
            VisualFileCategory cat = ClassifyFileExtension(name);
            size_t ci = static_cast<size_t>(cat);
            if (ci < kCatCount) {
                catBytes[ci] = SaturatingAddU64(catBytes[ci], node.totalBytes);
                catFiles[ci] = SaturatingAddU32(catFiles[ci], std::max(1u, node.totalFiles));
            }
            stats.trackedLargeFileBytes = SaturatingAddU64(stats.trackedLargeFileBytes, node.totalBytes);
            stats.trackedLargeFileCount = SaturatingAddU32(stats.trackedLargeFileCount, std::max(1u, node.totalFiles));

            VisualLargeFile entry;
            entry.nodeIdx = frame.idx;
            entry.name = std::move(name);
            entry.relativePath = frame.relPath.empty() ? entry.name : frame.relPath;
            entry.fullPath = (frame.idx == subtreeNodeIdx)
                                 ? stats.rootPath
                                 : util::JoinPath(stats.rootPath, entry.relativePath);
            entry.category = cat;
            entry.bytes = node.totalBytes;
            allFiles.push_back(std::move(entry));
        } else {
            if (node.smallFilesBytes > 0 || node.smallFilesCount > 0) {
                stats.unknownSmallBytes = SaturatingAddU64(stats.unknownSmallBytes, node.smallFilesBytes);
                stats.unknownSmallFiles = SaturatingAddU32(stats.unknownSmallFiles, node.smallFilesCount);
            }

            size_t guard = 0;
            for (uint32_t c = node.firstChildIdx;
                 c != kInvalidNode && c < snap.nodes.size() && guard++ < snap.nodes.size();
                 c = snap.nodes[c].nextSiblingIdx) {
                if (visited[c]) continue;
                std::wstring cname = snap.NodeNameWide(c);
                std::wstring nextRel = frame.relPath.empty() ? cname : (frame.relPath + L"\\" + cname);
                stack.push_back({c, std::move(nextRel)});
            }
        }
    }

    // Reconcile totals with subtree node totalBytes (folding any truncation gap into unknownSmallBucket)
    const uint64_t accounted = SaturatingAddU64(stats.trackedLargeFileBytes, stats.unknownSmallBytes);
    const uint64_t reportedBytes = snap.nodes[subtreeNodeIdx].totalBytes;
    if (reportedBytes > accounted) {
        stats.unknownSmallBytes = SaturatingAddU64(stats.unknownSmallBytes, reportedBytes - accounted);
        stats.totalBytes = reportedBytes;
    } else {
        stats.totalBytes = accounted;
    }

    const uint32_t accountedFiles = SaturatingAddU32(stats.trackedLargeFileCount, stats.unknownSmallFiles);
    const uint32_t reportedFiles = snap.nodes[subtreeNodeIdx].totalFiles;
    if (reportedFiles > accountedFiles) {
        stats.unknownSmallFiles = SaturatingAddU32(stats.unknownSmallFiles, reportedFiles - accountedFiles);
        stats.totalFiles = reportedFiles;
    } else {
        stats.totalFiles = accountedFiles;
    }

    stats.hasUnknownSmallBucket = (stats.unknownSmallBytes > 0 || stats.unknownSmallFiles > 0);

    // Sort & cap top large files
    std::sort(allFiles.begin(), allFiles.end(), [](const VisualLargeFile& a, const VisualLargeFile& b) {
        if (a.bytes != b.bytes) return a.bytes > b.bytes;
        if (a.relativePath != b.relativePath) return a.relativePath < b.relativePath;
        return a.nodeIdx < b.nodeIdx;
    });
    if (allFiles.size() > maxTopFiles) {
        allFiles.resize(maxTopFiles);
    }
    if (stats.totalBytes > 0) {
        for (auto& f : allFiles) {
            f.shareRatio = static_cast<double>(f.bytes) / static_cast<double>(stats.totalBytes);
        }
    }
    stats.topLargeFiles = std::move(allFiles);

    // Build type breakdown (preserving sum(typeStats.bytes) == stats.totalBytes)
    for (size_t i = 0; i < kCatCount; ++i) {
        if (catBytes[i] == 0 && catFiles[i] == 0) continue;
        FileTypeStat ts;
        ts.category = static_cast<VisualFileCategory>(i);
        ts.isUnknownSmallBucket = false;
        ts.label = FileCategoryLabel(ts.category);
        ts.bytes = catBytes[i];
        ts.fileCount = catFiles[i];
        ts.shareRatio = stats.totalBytes > 0
                            ? static_cast<double>(ts.bytes) / static_cast<double>(stats.totalBytes)
                            : 0.0;
        stats.typeStats.push_back(std::move(ts));
    }

    if (stats.hasUnknownSmallBucket) {
        FileTypeStat unk;
        unk.category = VisualFileCategory::Unknown;
        unk.isUnknownSmallBucket = true;
        unk.label = sysclean::i18n::Text(L"零散小文件/未知类型");
        unk.bytes = stats.unknownSmallBytes;
        unk.fileCount = stats.unknownSmallFiles;
        unk.shareRatio = stats.totalBytes > 0
                             ? static_cast<double>(unk.bytes) / static_cast<double>(stats.totalBytes)
                             : 0.0;
        stats.typeStats.push_back(std::move(unk));
    }

    std::sort(stats.typeStats.begin(), stats.typeStats.end(), [](const FileTypeStat& a, const FileTypeStat& b) {
        if (a.bytes != b.bytes) return a.bytes > b.bytes;
        if (a.isUnknownSmallBucket != b.isUnknownSmallBucket) return !a.isUnknownSmallBucket;
        return static_cast<int>(a.category) < static_cast<int>(b.category);
    });

    return stats;
}

// ---------- Growth Attribution & Analysis ----------

const wchar_t* AttributionSourceLabel(AttributionSource source) {
    switch (source) {
        case AttributionSource::Docker:          return L"Docker";
        case AttributionSource::Wsl:             return L"WSL";
        case AttributionSource::AiModelCache:    return sysclean::i18n::Text(L"AI 模型与缓存");
        case AttributionSource::Browser:         return sysclean::i18n::Text(L"浏览器");
        case AttributionSource::WindowsUpdate:   return sysclean::i18n::Text(L"Windows 更新与组件");
        case AttributionSource::DevPackageCache: return sysclean::i18n::Text(L"开发与包管理缓存");
        case AttributionSource::IdeAndEditor:    return sysclean::i18n::Text(L"IDE 与编辑器缓存");
        case AttributionSource::VirtualMachine:  return sysclean::i18n::Text(L"虚拟机与镜像");
        case AttributionSource::GamePlatform:    return sysclean::i18n::Text(L"游戏平台与着色器");
        case AttributionSource::MessagingApp:    return sysclean::i18n::Text(L"通讯与协作软件");
        case AttributionSource::SystemRestore:   return sysclean::i18n::Text(L"系统休眠/分页/还原");
        case AttributionSource::TempAndLogs:     return sysclean::i18n::Text(L"临时文件与崩溃日志");
        case AttributionSource::Downloads:       return sysclean::i18n::Text(L"下载目录");
        case AttributionSource::PathOnly:
        default:                                 return sysclean::i18n::Text(L"实际路径");
    }
}

HotspotAttribution AttributeGrowthPath(const std::wstring& fullPath) {
    HotspotAttribution attr;
    std::wstring trimmed = util::Trim(fullPath);
    bool isWslUri = util::StartsWithI(trimmed, L"WSL://");
    attr.actualPath = isWslUri ? trimmed : util::TrimTrailingSlash(util::NormalizeSlashes(trimmed));

    std::wstring lower = util::ToLower(attr.actualPath);
    std::wstring fileName = isWslUri ? L"" : util::GetFileName(lower);

    auto make = [&](AttributionSource src, const wchar_t* detail) -> HotspotAttribution {
        attr.source = src;
        attr.label = AttributionSourceLabel(src);
        attr.detail = detail;
        return attr;
    };

    // 1. Docker (check before WSL so docker-desktop / docker_data.vhdx attributes to Docker)
    if (HasAnySubpath(lower, {L"docker", L"dockerdesktop", L"docker-desktop", L"docker-desktop-data",
                              L"overlay2", L"buildkit", L".docker"}) ||
        fileName == L"docker_data.vhdx") {
        return make(AttributionSource::Docker, sysclean::i18n::Text(L"容器镜像、卷或 Docker Desktop 数据"));
    }

    // 2. WSL (check before VirtualMachine so ext4.vhdx attributes to WSL)
    if (isWslUri ||
        HasAnySubpath(lower, {L"lxss", L"wsl", L"canonicalgrouplimited"}) ||
        fileName == L"ext4.vhdx" ||
        lower.find(L"\\packages\\canonicalgrouplimited") != std::wstring::npos) {
        return make(AttributionSource::Wsl, sysclean::i18n::Text(L"WSL 子系统虚拟磁盘或发行版数据"));
    }

    // 3. AI Model & Framework Caches
    if (HasAnySubpath(lower, {L"huggingface", L".ollama", L"ollama\\models", L"lm studio", L"lm-studio",
                              L"comfyui", L"stable-diffusion", L".cache\\torch", L"torch\\hub",
                              L"transformers", L".cache\\whisper", L"modelscope", L".modelscope",
                              L"nvidia\\cudnn", L"models\\blobs"}) ||
        HasAnySuffix(lower, {L".gguf", L".safetensors", L".ckpt"})) {
        return make(AttributionSource::AiModelCache, sysclean::i18n::Text(L"本地大模型权重或 AI 推理缓存"));
    }

    // 4. Browsers
    if (HasAnySubpath(lower, {L"google\\chrome", L"microsoft\\edge", L"mozilla\\firefox",
                              L"bravesoftware\\brave-browser", L"opera software", L"vivaldi",
                              L"chromium", L"arc\\user data"})) {
        return make(AttributionSource::Browser, sysclean::i18n::Text(L"浏览器缓存、扩展或用户数据"));
    }

    // 5. Windows Update & Servicing
    if (HasAnySubpath(lower, {L"windows\\softwaredistribution", L"deliveryoptimization",
                              L"$windows.~bt", L"$windows.~ws", L"windows\\winsxs",
                              L"windows\\installer", L"windows\\servicing", L"windows\\catroot2",
                              L"windows\\temp", L"patchcache"})) {
        return make(AttributionSource::WindowsUpdate, sysclean::i18n::Text(L"Windows 更新下载、传递优化或系统组件"));
    }

    // 6. Dev & Package Manager Caches
    if (HasAnySubpath(lower, {L"npm-cache", L".npm", L"pnpm", L"yarn\\cache", L"pip\\cache",
                              L".cache\\pip", L".cache\\uv", L"uv\\cache", L"conda\\pkgs",
                              L".conda", L".cargo", L".rustup", L"go\\pkg\\mod", L"go-build",
                              L".gradle", L".m2\\repository", L".nuget", L"nuget\\packages",
                              L"winget", L"vcpkg", L"node_modules", L"__pycache__"})) {
        return make(AttributionSource::DevPackageCache, sysclean::i18n::Text(L"开发依赖包或构建缓存"));
    }

    // 7. IDE & Editor Caches
    if (HasAnySubpath(lower, {L"code\\cache", L"code\\cacheddata", L"code\\user\\workspacestorage",
                              L"cursor", L"jetbrains", L"visualstudio", L"microsoft\\visualstudio",
                              L"android studio", L"android\\sdk"})) {
        return make(AttributionSource::IdeAndEditor, sysclean::i18n::Text(L"编辑器索引、插件或工作区缓存"));
    }

    // 8. Virtual Machines & Disk Images
    if (HasAnySubpath(lower, {L"vmware", L"virtualbox", L"hyper-v", L"virtual hard disks"}) ||
        HasAnySuffix(lower, {L".vhdx", L".vhd", L".vmdk", L".vdi", L".ova", L".qcow2"})) {
        return make(AttributionSource::VirtualMachine, sysclean::i18n::Text(L"虚拟机磁盘或系统镜像文件"));
    }

    // 9. Game Platforms & Shader Caches
    if (HasAnySubpath(lower, {L"steam\\steamapps", L"epic games", L"wegame", L"riot games",
                              L"battle.net", L"ea games", L"ubisoft", L"d3dscache",
                              L"nv_cache", L"dxcache", L"shadercache"})) {
        return make(AttributionSource::GamePlatform, sysclean::i18n::Text(L"游戏资源或 GPU 着色器缓存"));
    }

    // 10. Messaging & Collaboration Apps
    if (HasAnySubpath(lower, {L"wechat files", L"xwechat", L"tencent files", L"qqnt",
                              L"dingtalk", L"feishu", L"lark", L"slack", L"discord",
                              L"microsoft\\teams", L"telegram desktop"})) {
        return make(AttributionSource::MessagingApp, sysclean::i18n::Text(L"即时通讯缓存或聊天文件"));
    }

    // 11. System Restore, Hibernation, Pagefile, Recycle Bin
    if (fileName == L"hiberfil.sys" || fileName == L"pagefile.sys" || fileName == L"swapfile.sys" ||
        HasAnySubpath(lower, {L"system volume information", L"$recycle.bin"})) {
        return make(AttributionSource::SystemRestore, sysclean::i18n::Text(L"系统休眠/分页文件、还原点或回收站"));
    }

    // 12. Temp & Crash Logs
    if (fileName == L"memory.dmp" ||
        HasAnySubpath(lower, {L"appdata\\local\\temp", L"crashdumps", L"minidump",
                              L"windows\\logs", L"wer\\reportarchive", L"wer\\reportqueue"})) {
        return make(AttributionSource::TempAndLogs, sysclean::i18n::Text(L"临时文件、日志或崩溃转储"));
    }

    // 13. Downloads
    if (ContainsPathSubpath(lower, L"downloads")) {
        return make(AttributionSource::Downloads, sysclean::i18n::Text(L"用户下载目录"));
    }

    // Fallback: actual path
    attr.source = AttributionSource::PathOnly;
    attr.label = attr.actualPath;
    attr.detail = sysclean::i18n::Text(L"按实际路径归因");
    return attr;
}

bool MeetsGrowthThreshold(
    uint64_t oldBytes,
    uint64_t newBytes,
    int64_t deltaBytes,
    const GrowthThresholds& thresholds,
    bool& outMetAbsolute,
    bool& outMetRelative) {
    outMetAbsolute = false;
    outMetRelative = false;

    const uint64_t absDelta = AbsMagnitude(deltaBytes);
    if (absDelta == 0) return false;

    outMetAbsolute = (absDelta >= thresholds.absoluteBytes);

    if (oldBytes > 0) {
        double pct = (static_cast<double>(absDelta) / static_cast<double>(oldBytes)) * 100.0;
        outMetRelative = (absDelta >= thresholds.relativeMinBytes && (pct + 1e-9) >= thresholds.relativePercent);
    } else if (newBytes > 0 && thresholds.includeAddedAsRelative) {
        outMetRelative = (absDelta >= thresholds.relativeMinBytes);
    }
    return outMetAbsolute || outMetRelative;
}

GrowthReport AnalyzeGrowth(
    const SpaceSnapshot& oldSnap,
    const SpaceSnapshot& newSnap,
    const GrowthThresholds& thresholds) {
    GrowthReport report;
    report.thresholds = thresholds;

    if (oldSnap.nodes.empty() || newSnap.nodes.empty()) {
        report.errorMessage = sysclean::i18n::Text(L"快照数据为空，无法执行增长对比");
        return report;
    }

    std::wstring oldNorm = NormalizeSnapshotRootPath(oldSnap.rootPath);
    std::wstring newNorm = NormalizeSnapshotRootPath(newSnap.rootPath);
    if (BuildNormalizedRootKey(oldNorm) != BuildNormalizedRootKey(newNorm)) {
        report.errorMessage = sysclean::i18n::Text(L"快照目标路径不一致，无法对比: 基线=") + oldNorm + sysclean::i18n::Text(L" / 当前=") + newNorm;
        return report;
    }

    if (oldSnap.timestampUnix == 0 || newSnap.timestampUnix == 0) {
        report.errorMessage = sysclean::i18n::Text(L"快照缺少有效时间戳，无法执行增长对比");
        return report;
    }

    if (newSnap.timestampUnix < oldSnap.timestampUnix) {
        report.errorMessage = sysclean::i18n::Text(L"对比时间顺序无效：当前快照早于基线快照");
        return report;
    }

    if (newSnap.timestampUnix == oldSnap.timestampUnix) {
        report.errorMessage = sysclean::i18n::Text(L"对比时间无效：当前快照时间必须晚于基线快照");
        return report;
    }

    report.normalizedRootPath = newNorm;
    report.oldTimestampUnix = oldSnap.timestampUnix;
    report.newTimestampUnix = newSnap.timestampUnix;
    report.elapsedSeconds = newSnap.timestampUnix - oldSnap.timestampUnix;
    report.diff = DiffSpaceSnapshots(oldSnap, newSnap);

    if (report.diff.nodes.empty()) {
        report.errorMessage = sysclean::i18n::Text(L"生成差异树失败");
        return report;
    }

    const auto& root = report.diff.nodes[0];
    report.oldTotalBytes = root.oldBytes;
    report.newTotalBytes = root.newBytes;
    report.totalDeltaBytes = SafeSignedDelta(root.oldBytes, root.newBytes);
    if (root.oldBytes > 0) {
        report.totalGrowthPercent = (static_cast<double>(report.totalDeltaBytes) /
                                     static_cast<double>(root.oldBytes)) * 100.0;
    }

    struct CandidateInfo {
        uint32_t idx = 0;
        uint32_t depth = 0;
        uint64_t absDelta = 0;
        bool metAbs = false;
        bool metRel = false;
        std::wstring relPath;
    };

    auto meetsAt = [&](uint32_t idx, bool& metAbs, bool& metRel) -> bool {
        const auto& dn = report.diff.nodes[idx];
        return MeetsGrowthThreshold(dn.oldBytes, dn.newBytes, dn.deltaBytes, thresholds, metAbs, metRel);
    };

    auto isPassThrough = [&](uint32_t idx, bool isGrowth) -> bool {
        const auto& dn = report.diff.nodes[idx];
        if (dn.isFile || dn.isSmallFilesAggregate) return false;
        const double parentAbs = static_cast<double>(AbsMagnitude(dn.deltaBytes));
        if (parentAbs <= 0.0) return false;
        const double thresh = parentAbs * std::clamp(thresholds.passThroughRatio, 0.0, 1.0);

        for (uint32_t c : dn.children) {
            if (c >= report.diff.nodes.size()) continue;
            const auto& ch = report.diff.nodes[c];
            if (ch.isSmallFilesAggregate) continue;
            if (isGrowth && ch.deltaBytes <= 0) continue;
            if (!isGrowth && ch.deltaBytes >= 0) continue;
            if (static_cast<double>(AbsMagnitude(ch.deltaBytes)) >= thresh) {
                bool cmAbs = false;
                bool cmRel = false;
                // Only treat parent as pass-through if the dominant child itself qualifies,
                // so a significant parent delta is never silently lost.
                if (meetsAt(c, cmAbs, cmRel)) {
                    return true;
                }
            }
        }
        return false;
    };

    std::vector<CandidateInfo> growthCands;
    std::vector<CandidateInfo> shrinkCands;

    for (uint32_t i = 1; i < report.diff.nodes.size(); ++i) {
        const auto& dn = report.diff.nodes[i];
        // Skip directory-level small-files aggregate nodes (represented by parent dir),
        // but keep root-level aggregate so root-only small-file spikes are not dropped.
        if (dn.isSmallFilesAggregate && dn.parentIdx != 0) continue;
        if (dn.deltaBytes == 0) continue;

        bool metAbs = false;
        bool metRel = false;
        if (!meetsAt(i, metAbs, metRel)) continue;

        bool isGrowth = (dn.deltaBytes > 0);
        if (isPassThrough(i, isGrowth)) continue;

        CandidateInfo ci;
        ci.idx = i;
        ci.depth = DiffNodeDepth(report.diff, i);
        ci.absDelta = AbsMagnitude(dn.deltaBytes);
        ci.metAbs = metAbs;
        ci.metRel = metRel;
        ci.relPath = report.diff.BuildRelativePath(i);
        if (isGrowth) growthCands.push_back(std::move(ci));
        else shrinkCands.push_back(std::move(ci));
    }

    auto candSorter = [&](const CandidateInfo& a, const CandidateInfo& b) {
        if (a.absDelta != b.absDelta) return a.absDelta > b.absDelta;
        if (a.depth != b.depth) return a.depth > b.depth; // Prefer more specific path on tie
        if (a.relPath != b.relPath) return a.relPath < b.relPath;
        return a.idx < b.idx;
    };
    std::sort(growthCands.begin(), growthCands.end(), candSorter);
    std::sort(shrinkCands.begin(), shrinkCands.end(), candSorter);

    auto pickHotspots = [&](const std::vector<CandidateInfo>& cands, std::vector<GrowthHotspot>& out) {
        std::unordered_set<std::wstring> seenPaths;
        for (const auto& ci : cands) {
            if (out.size() >= thresholds.maxHotspots) break;

            bool overlaps = false;
            for (const auto& ex : out) {
                if (IsDiffAncestorOf(report.diff, ci.idx, ex.diffNodeIdx) ||
                    IsDiffAncestorOf(report.diff, ex.diffNodeIdx, ci.idx)) {
                    overlaps = true;
                    break;
                }
            }
            if (overlaps) continue;

            std::wstring fullPath = report.diff.BuildFullPath(ci.idx);
            std::wstring canon = util::CanonicalKey(util::NormalizeSlashes(fullPath));
            if (report.diff.nodes[ci.idx].isSmallFilesAggregate) {
                canon += L"|[small]";
            }
            if (seenPaths.count(canon)) continue;
            seenPaths.insert(canon);

            const auto& dn = report.diff.nodes[ci.idx];
            GrowthHotspot hs;
            hs.diffNodeIdx = ci.idx;
            hs.status = dn.status;
            hs.isFile = dn.isFile;
            hs.isSmallFilesAggregate = dn.isSmallFilesAggregate;
            hs.isNew = (dn.oldBytes == 0 && dn.newBytes > 0);
            hs.metAbsoluteRule = ci.metAbs;
            hs.metRelativeRule = ci.metRel;
            hs.oldBytes = dn.oldBytes;
            hs.newBytes = dn.newBytes;
            hs.deltaBytes = dn.deltaBytes;
            hs.growthPercent = (!hs.isNew && dn.oldBytes > 0)
                                   ? (static_cast<double>(ci.absDelta) / static_cast<double>(dn.oldBytes)) * 100.0
                                   : 0.0;
            hs.relativePath = ci.relPath;
            hs.fullPath = std::move(fullPath);
            hs.attribution = AttributeGrowthPath(hs.fullPath);
            out.push_back(std::move(hs));
        }
    };

    pickHotspots(growthCands, report.growthHotspots);
    pickHotspots(shrinkCands, report.shrinkHotspots);

    // Aggregate attribution totals from deduplicated hotspots
    std::unordered_map<std::wstring, size_t> attrIndex;
    auto accumulateAttr = [&](const GrowthHotspot& hs) {
        std::wstring key = (hs.attribution.source == AttributionSource::PathOnly)
                               ? (L"PATH|" + util::CanonicalKey(hs.attribution.actualPath))
                               : (L"SRC|" + std::to_wstring(static_cast<int>(hs.attribution.source)));
        auto it = attrIndex.find(key);
        if (it == attrIndex.end()) {
            size_t pos = report.attributionTotals.size();
            attrIndex[key] = pos;
            AttributionSummary sum;
            sum.source = hs.attribution.source;
            sum.label = hs.attribution.label;
            report.attributionTotals.push_back(std::move(sum));
            it = attrIndex.find(key);
        }
        auto& sum = report.attributionTotals[it->second];
        if (hs.deltaBytes > 0) {
            sum.growthBytes = SaturatingAddU64(sum.growthBytes, AbsMagnitude(hs.deltaBytes));
        } else {
            sum.shrinkBytes = SaturatingAddU64(sum.shrinkBytes, AbsMagnitude(hs.deltaBytes));
        }
        sum.netDeltaBytes = SafeSignedDelta(sum.shrinkBytes, sum.growthBytes);
        sum.hotspotCount = SaturatingAddU32(sum.hotspotCount, 1u);
    };

    for (const auto& hs : report.growthHotspots) accumulateAttr(hs);
    for (const auto& hs : report.shrinkHotspots) accumulateAttr(hs);

    std::sort(report.attributionTotals.begin(), report.attributionTotals.end(),
              [](const AttributionSummary& a, const AttributionSummary& b) {
                  uint64_t ma = AbsMagnitude(a.netDeltaBytes);
                  uint64_t mb = AbsMagnitude(b.netDeltaBytes);
                  if (ma != mb) return ma > mb;
                  if (a.growthBytes != b.growthBytes) return a.growthBytes > b.growthBytes;
                  return a.label < b.label;
              });

    report.valid = true;
    return report;
}

// ---------- Baseline Selector & Trend from Metadata ----------

std::wstring FormatUnixDateTime(uint64_t unixSec) {
    SYSTEMTIME st = {};
    if (!UnixToLocalSystemTime(unixSec, st)) return L"--";
    wchar_t buf[32] = {};
    swprintf(buf, 32, L"%04d-%02d-%02d %02d:%02d", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
    return buf;
}

std::wstring FormatUnixDate(uint64_t unixSec) {
    SYSTEMTIME st = {};
    if (!UnixToLocalSystemTime(unixSec, st)) return L"--";
    wchar_t buf[24] = {};
    swprintf(buf, 24, L"%04d-%02d-%02d", st.wYear, st.wMonth, st.wDay);
    return buf;
}

BaselineSelection SelectBaselineSnapshot(
    const std::vector<SnapshotMeta>& snapshots,
    const std::wstring& targetRootPath,
    BaselineMode mode,
    uint64_t currentTimestampUnix,
    uint64_t customTargetUnix,
    const std::wstring& customFilePath) {
    BaselineSelection sel;
    sel.mode = mode;

    const std::wstring targetKey = BuildNormalizedRootKey(targetRootPath);
    std::vector<SnapshotMeta> matching;
    matching.reserve(snapshots.size());
    for (const auto& m : snapshots) {
        if (m.timestampUnix == 0) continue;
        if (BuildNormalizedRootKey(m.rootPath) != targetKey) continue;
        matching.push_back(m);
    }

    if (matching.empty()) {
        sel.errorMessage = sysclean::i18n::Text(L"当前目标路径没有可用的历史快照");
        return sel;
    }

    std::sort(matching.begin(), matching.end(), [](const SnapshotMeta& a, const SnapshotMeta& b) {
        if (a.timestampUnix != b.timestampUnix) return a.timestampUnix < b.timestampUnix;
        return a.filePath < b.filePath;
    });

    // Pick current snapshot
    size_t currentIdx = matching.size() - 1;
    if (currentTimestampUnix > 0) {
        bool foundCur = false;
        for (size_t i = matching.size(); i-- > 0;) {
            if (matching[i].timestampUnix <= currentTimestampUnix) {
                currentIdx = i;
                foundCur = true;
                break;
            }
        }
        if (!foundCur) {
            sel.errorMessage = sysclean::i18n::Text(L"未找到指定时间点及之前的当前快照");
            return sel;
        }
    }

    sel.current = matching[currentIdx];
    sel.currentDateText = FormatUnixDateTime(sel.current.timestampUnix);

    std::vector<SnapshotMeta> earlier;
    for (size_t i = 0; i < currentIdx; ++i) {
        if (matching[i].timestampUnix < sel.current.timestampUnix) {
            earlier.push_back(matching[i]);
        }
    }

    if (earlier.empty()) {
        sel.errorMessage = sysclean::i18n::Text(L"没有早于当前快照 (") + sel.currentDateText + sysclean::i18n::Text(L") 的历史基线");
        return sel;
    }

    auto pickClosest = [&](uint64_t targetTs) -> size_t {
        size_t bestIdx = 0;
        uint64_t bestDiff = (earlier[0].timestampUnix >= targetTs)
                                ? (earlier[0].timestampUnix - targetTs)
                                : (targetTs - earlier[0].timestampUnix);
        for (size_t i = 1; i < earlier.size(); ++i) {
            uint64_t diff = (earlier[i].timestampUnix >= targetTs)
                                ? (earlier[i].timestampUnix - targetTs)
                                : (targetTs - earlier[i].timestampUnix);
            if (diff < bestDiff) {
                bestDiff = diff;
                bestIdx = i;
            }
        }
        return bestIdx;
    };

    size_t pickedIdx = 0;
    if (mode == BaselineMode::Prior) {
        pickedIdx = earlier.size() - 1;
        sel.targetTimestampUnix = earlier[pickedIdx].timestampUnix;
    } else if (mode == BaselineMode::Days7) {
        uint64_t span = 7ULL * kSecondsPerDay;
        sel.targetTimestampUnix = (sel.current.timestampUnix > span) ? (sel.current.timestampUnix - span) : 0;
        pickedIdx = pickClosest(sel.targetTimestampUnix);
    } else if (mode == BaselineMode::Days30) {
        uint64_t span = 30ULL * kSecondsPerDay;
        sel.targetTimestampUnix = (sel.current.timestampUnix > span) ? (sel.current.timestampUnix - span) : 0;
        pickedIdx = pickClosest(sel.targetTimestampUnix);
    } else {
        // Custom mode
        if (!customFilePath.empty()) {
            std::wstring customKey = util::CanonicalKey(util::NormalizeSlashes(customFilePath));
            bool matched = false;
            for (size_t i = 0; i < earlier.size(); ++i) {
                if (util::CanonicalKey(util::NormalizeSlashes(earlier[i].filePath)) == customKey) {
                    pickedIdx = i;
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                sel.errorMessage = sysclean::i18n::Text(L"未找到指定的自定义基线快照，或该快照不早于当前快照");
                return sel;
            }
            sel.targetTimestampUnix = earlier[pickedIdx].timestampUnix;
        } else if (customTargetUnix > 0) {
            if (customTargetUnix >= sel.current.timestampUnix) {
                sel.errorMessage = sysclean::i18n::Text(L"自定义基线时间必须早于当前快照时间 (") + sel.currentDateText + L")";
                return sel;
            }
            sel.targetTimestampUnix = customTargetUnix;
            pickedIdx = pickClosest(customTargetUnix);
        } else {
            sel.errorMessage = sysclean::i18n::Text(L"自定义基线需要指定快照文件或目标日期");
            return sel;
        }
    }

    sel.baseline = earlier[pickedIdx];
    sel.baselineDateText = FormatUnixDateTime(sel.baseline.timestampUnix);
    sel.actualSpanSeconds = SafeSignedDelta(sel.baseline.timestampUnix, sel.current.timestampUnix);
    sel.offsetFromTargetSeconds = SafeSignedDelta(sel.targetTimestampUnix, sel.baseline.timestampUnix);
    sel.found = true;

    const wchar_t* modeName = sysclean::i18n::Text(L"上次快照");
    if (mode == BaselineMode::Days7) modeName = sysclean::i18n::Text(L"7天前");
    else if (mode == BaselineMode::Days30) modeName = sysclean::i18n::Text(L"30天前");
    else if (mode == BaselineMode::Custom) modeName = sysclean::i18n::Text(L"自定义");

    sel.summary = std::wstring(modeName) + sysclean::i18n::Text(L" 基线: ") + sel.baselineDateText +
                  sysclean::i18n::Text(L" → 当前: ") + sel.currentDateText +
                  sysclean::i18n::Text(L"（间隔 ") + FormatSpanFriendly(sel.actualSpanSeconds) + L"）";
    if (sel.offsetFromTargetSeconds != 0) {
        sel.summary += sysclean::i18n::Text(L" [目标偏差 ") +
                       std::wstring(sel.offsetFromTargetSeconds > 0 ? L"+" : L"-") +
                       FormatSpanFriendly(sel.offsetFromTargetSeconds) + L"]";
    }
    return sel;
}

SpaceTrend BuildTrendFromMetadata(
    const std::vector<SnapshotMeta>& snapshots,
    const std::wstring& targetRootPath) {
    SpaceTrend trend;
    trend.rootPath = NormalizeSnapshotRootPath(targetRootPath);
    const std::wstring targetKey = BuildNormalizedRootKey(trend.rootPath);

    std::vector<SnapshotMeta> matching;
    matching.reserve(snapshots.size());
    for (const auto& m : snapshots) {
        if (m.timestampUnix == 0) continue;
        if (BuildNormalizedRootKey(m.rootPath) != targetKey) continue;
        matching.push_back(m);
    }

    if (matching.empty()) {
        trend.errorMessage = sysclean::i18n::Text(L"暂无可用于生成趋势的快照元数据");
        return trend;
    }

    std::sort(matching.begin(), matching.end(), [](const SnapshotMeta& a, const SnapshotMeta& b) {
        if (a.timestampUnix != b.timestampUnix) return a.timestampUnix < b.timestampUnix;
        return a.filePath < b.filePath;
    });

    trend.points.reserve(matching.size());
    const uint64_t firstBytes = matching.front().rootTotalBytes;
    uint64_t prevBytes = firstBytes;
    uint64_t minB = firstBytes;
    uint64_t maxB = firstBytes;

    for (size_t i = 0; i < matching.size(); ++i) {
        const auto& m = matching[i];
        TrendPoint tp;
        tp.timestampUnix = m.timestampUnix;
        tp.dateText = FormatUnixDateTime(m.timestampUnix);
        SYSTEMTIME st = {};
        if (UnixToLocalSystemTime(m.timestampUnix, st)) {
            wchar_t sbuf[16] = {};
            swprintf(sbuf, 16, L"%02d-%02d", st.wMonth, st.wDay);
            tp.shortDateText = sbuf;
        } else {
            tp.shortDateText = L"--";
        }
        tp.totalBytes = m.rootTotalBytes;
        tp.totalFiles = m.rootTotalFiles;
        tp.deltaFromPrevBytes = (i == 0) ? 0 : SafeSignedDelta(prevBytes, m.rootTotalBytes);
        tp.deltaFromFirstBytes = (i == 0) ? 0 : SafeSignedDelta(firstBytes, m.rootTotalBytes);
        tp.filePath = m.filePath;

        minB = std::min(minB, m.rootTotalBytes);
        maxB = std::max(maxB, m.rootTotalBytes);
        prevBytes = m.rootTotalBytes;
        trend.points.push_back(std::move(tp));
    }

    trend.minBytes = minB;
    trend.maxBytes = maxB;
    trend.totalDeltaBytes = SafeSignedDelta(firstBytes, matching.back().rootTotalBytes);

    if (matching.size() >= 2 && matching.back().timestampUnix > matching.front().timestampUnix) {
        uint64_t span = matching.back().timestampUnix - matching.front().timestampUnix;
        if (span >= kSecondsPerHour) {
            double perDay = (static_cast<double>(trend.totalDeltaBytes) * static_cast<double>(kSecondsPerDay)) /
                            static_cast<double>(span);
            constexpr double kSafeMaxI64 = 9.0e18;
            constexpr double kSafeMinI64 = -9.0e18;
            trend.averageBytesPerDay = static_cast<int64_t>(std::clamp(perDay, kSafeMinI64, kSafeMaxI64));
        }
    }

    trend.valid = true;
    trend.summary = sysclean::i18n::Text(L"共 ") + std::to_wstring(trend.points.size()) + sysclean::i18n::Text(L" 次快照（") +
                    FormatUnixDate(matching.front().timestampUnix) + L" ~ " +
                    FormatUnixDate(matching.back().timestampUnix) + sysclean::i18n::Text(L"），净变化 ") +
                    FormatSignedBytes(trend.totalDeltaBytes);
    if (trend.averageBytesPerDay != 0) {
        trend.summary += sysclean::i18n::Text(L"，日均 ") + FormatSignedBytes(trend.averageBytesPerDay) + sysclean::i18n::Text(L"/天");
    }
    return trend;
}

// ---------- Regression Self-Test ----------

bool TestVisual(std::string& error) {
    error.clear();

    // 1. Empty snapshot handling
    {
        SpaceSnapshot empty;
        TreemapOptions opts;
        opts.width = 800.0f;
        opts.height = 500.0f;
        TreemapLayout lay = BuildTreemapLayout(empty, 0, opts);
        if (!lay.items.empty() || lay.totalBytes != 0 || lay.HitTest(10.0f, 10.0f) != -1) {
            error = "empty snapshot treemap should be empty";
            return false;
        }
        SubtreeFileStats st = ComputeSubtreeFileStats(empty, 0, 100);
        if (st.totalBytes != 0 || !st.topLargeFiles.empty() || !st.typeStats.empty()) {
            error = "empty snapshot stats should be empty";
            return false;
        }
        GrowthReport gr = AnalyzeGrowth(empty, empty);
        if (gr.valid || gr.errorMessage.empty()) {
            error = "empty snapshot growth analysis must fail";
            return false;
        }
    }

    // 2. Treemap area preservation, smallFilesBytes, unaccountedBytes, capping, tiny grouping, hit test, no overlap
    {
        SpaceSnapshot snap;
        snap.rootPath = L"C:\\Test";
        snap.timestampUnix = 1700000000ULL;
        uint32_t root = TestAddSnapNode(snap, kInvalidNode, snap.rootPath, false, 0, 0, 50ULL * kVisualMiB, 500);
        uint32_t dirBig = TestAddSnapNode(snap, root, L"BigDir", false, 20ULL * kVisualGiB, 10);
        TestAddSnapNode(snap, dirBig, L"movie.mp4", true, 20ULL * kVisualGiB, 1);
        TestAddSnapNode(snap, root, L"archive.zip", true, 12ULL * kVisualGiB, 1);
        for (int i = 0; i < 60; ++i) {
            // Tiny files & folders that trigger both tiny grouping and maxRectangles cap
            TestAddSnapNode(snap, root, L"item_" + std::to_wstring(i) + L".log",
                            true, static_cast<uint64_t>((i + 1) * 2) * kVisualMiB, 1);
        }
        TestRecalcBottomUp(snap);
        // Inject intentional unaccounted bytes (simulates maxNodes truncation)
        const uint64_t injectedGap = 1ULL * kVisualGiB;
        snap.nodes[root].totalBytes += injectedGap;

        TreemapOptions opts;
        opts.width = 1000.0f;
        opts.height = 600.0f;
        opts.maxRectangles = 12;
        opts.minRectAreaPx = 200.0f;

        TreemapLayout lay1 = BuildTreemapLayout(snap, root, opts);
        TreemapLayout lay2 = BuildTreemapLayout(snap, root, opts);

        if (lay1.items.size() > opts.maxRectangles) {
            error = "treemap exceeded maxRectangles cap";
            return false;
        }
        if (lay1.smallFilesBytes != 50ULL * kVisualMiB) {
            error = "treemap smallFilesBytes mismatch";
            return false;
        }
        if (lay1.unaccountedBytes != injectedGap || lay1.otherGroupedBytes < injectedGap) {
            error = "treemap unaccountedBytes not preserved in OtherGroup";
            return false;
        }
        if (!CheckLayoutInvariants(lay1, snap.nodes[root].totalBytes, error, "normal_treemap")) {
            return false;
        }
        // Determinism check
        if (lay1.items.size() != lay2.items.size()) {
            error = "treemap layout not deterministic (size)";
            return false;
        }
        for (size_t i = 0; i < lay1.items.size(); ++i) {
            if (lay1.items[i].nodeIdx != lay2.items[i].nodeIdx ||
                lay1.items[i].rect.x != lay2.items[i].rect.x ||
                lay1.items[i].rect.y != lay2.items[i].rect.y ||
                lay1.items[i].rect.w != lay2.items[i].rect.w ||
                lay1.items[i].rect.h != lay2.items[i].rect.h) {
                error = "treemap layout not deterministic (rect)";
                return false;
            }
        }
        // Hit test & navigability & tooltips
        bool foundBigDir = false;
        for (size_t i = 0; i < lay1.items.size(); ++i) {
            const auto& it = lay1.items[i];
            if (it.tooltip.empty()) {
                error = "treemap item missing tooltip";
                return false;
            }
            if (it.nodeIdx == dirBig) {
                foundBigDir = true;
                if (!it.navigable) {
                    error = "directory item must be navigable";
                    return false;
                }
            }
            if (it.isGrouped && it.navigable) {
                error = "grouped item must not be navigable";
                return false;
            }
            if (it.rect.w > 1.0f && it.rect.h > 1.0f) {
                float cx = it.rect.x + it.rect.w * 0.5f;
                float cy = it.rect.y + it.rect.h * 0.5f;
                if (lay1.HitTest(cx, cy) != static_cast<int>(i)) {
                    error = "treemap HitTest failed at rectangle center";
                    return false;
                }
            }
        }
        if (!foundBigDir) {
            error = "expected BigDir in treemap layout";
            return false;
        }
        if (lay1.HitTest(-1.0f, 10.0f) != -1 || lay1.HitTest(1000.0f, 10.0f) != -1) {
            error = "treemap HitTest must return -1 outside bounds";
            return false;
        }
    }

    // 3. Huge multi-PiB synthetic snapshot (overflow & aspect safety)
    {
        const uint64_t kTiB = 1024ULL * kVisualGiB;
        const uint64_t kPiB = 1024ULL * kTiB;
        SpaceSnapshot huge;
        huge.rootPath = L"Z:\\Huge";
        huge.timestampUnix = 1700000000ULL;
        uint32_t root = TestAddSnapNode(huge, kInvalidNode, huge.rootPath, false, 0, 0, 300ULL * kTiB, 100000);
        TestAddSnapNode(huge, root, L"cluster_a.vhdx", true, 4ULL * kPiB, 1);
        TestAddSnapNode(huge, root, L"cluster_b.gguf", true, 2ULL * kPiB, 1);
        TestAddSnapNode(huge, root, L"archive.tar", true, 700ULL * kTiB, 1);
        TestRecalcBottomUp(huge);

        TreemapOptions opts;
        opts.width = 1280.0f;
        opts.height = 720.0f;
        TreemapLayout lay = BuildTreemapLayout(huge, root, opts);
        if (!CheckLayoutInvariants(lay, huge.nodes[root].totalBytes, error, "huge_treemap")) {
            return false;
        }
        SubtreeFileStats st = ComputeSubtreeFileStats(huge, root, 100);
        if (st.totalBytes != huge.nodes[root].totalBytes || !st.hasUnknownSmallBucket) {
            error = "huge snapshot stats mismatch";
            return false;
        }
    }

    // 4. Top-100 large file stats subtree with unknown small bucket
    {
        SpaceSnapshot snap;
        snap.rootPath = L"C:\\Stats";
        snap.timestampUnix = 1700000000ULL;
        uint32_t root = TestAddSnapNode(snap, kInvalidNode, snap.rootPath, false, 0, 0, 12ULL * kVisualMiB, 30);
        uint32_t sub = TestAddSnapNode(snap, root, L"Sub", false, 0, 0, 8ULL * kVisualMiB, 20);
        for (int i = 0; i < 125; ++i) {
            std::wstring ext = (i % 3 == 0) ? L".mp4" : ((i % 3 == 1) ? L".gguf" : L".xyz");
            TestAddSnapNode(snap, sub, L"f_" + std::to_wstring(i) + ext,
                            true, static_cast<uint64_t>(10 + i) * kVisualMiB, 1);
        }
        TestAddSnapNode(snap, root, L"outside.iso", true, 9ULL * kVisualGiB, 1);
        TestRecalcBottomUp(snap);

        SubtreeFileStats subStats = ComputeSubtreeFileStats(snap, sub, 100);
        if (subStats.topLargeFiles.size() != 100) {
            error = "topLargeFiles must be capped to 100";
            return false;
        }
        for (size_t i = 1; i < subStats.topLargeFiles.size(); ++i) {
            if (subStats.topLargeFiles[i].bytes > subStats.topLargeFiles[i - 1].bytes) {
                error = "topLargeFiles not sorted descending";
                return false;
            }
        }
        if (!subStats.hasUnknownSmallBucket || subStats.unknownSmallBytes != 8ULL * kVisualMiB) {
            error = "subtree unknownSmallBucket mismatch";
            return false;
        }
        uint64_t typeSum = 0;
        for (const auto& ts : subStats.typeStats) typeSum = SaturatingAddU64(typeSum, ts.bytes);
        if (typeSum != subStats.totalBytes) {
            error = "typeStats byte sum mismatch";
            return false;
        }
    }

    // 5. Growth validation (mismatched root, bad timestamps, normalized root equivalence)
    {
        SpaceSnapshot a, b;
        a.rootPath = L"C:\\Users\\Alice";
        a.timestampUnix = 1700000000ULL;
        TestAddSnapNode(a, kInvalidNode, a.rootPath, false, 1ULL * kVisualGiB, 1);

        b.rootPath = L"D:\\Other";
        b.timestampUnix = 1700086400ULL;
        TestAddSnapNode(b, kInvalidNode, b.rootPath, false, 2ULL * kVisualGiB, 1);

        if (AnalyzeGrowth(a, b).valid) {
            error = "mismatched roots must fail AnalyzeGrowth";
            return false;
        }

        // Same root different casing/slash + invalid timestamps
        b.rootPath = L"c:/users/alice/";
        b.timestampUnix = a.timestampUnix;
        if (AnalyzeGrowth(a, b).valid) {
            error = "equal timestamps must fail AnalyzeGrowth";
            return false;
        }
        b.timestampUnix = a.timestampUnix - 10;
        if (AnalyzeGrowth(a, b).valid) {
            error = "reversed timestamps must fail AnalyzeGrowth";
            return false;
        }
        b.timestampUnix = 0;
        if (AnalyzeGrowth(a, b).valid) {
            error = "zero timestamp must fail AnalyzeGrowth";
            return false;
        }
    }

    // 6. Growth thresholds, added files, shrink, deduplication, attribution
    {
        auto buildPair = [](SpaceSnapshot& oldS, SpaceSnapshot& newS) {
            oldS.rootPath = L"C:\\";
            oldS.timestampUnix = 1700000000ULL;
            uint32_t oRoot = TestAddSnapNode(oldS, kInvalidNode, oldS.rootPath, false, 0, 0);
            // A: 10 GiB -> 11.1 GiB (+1.1 GiB, +11%) -> passes default abs rule
            TestAddSnapNode(oldS, oRoot, L"AbsGrow.bin", true, 10ULL * kVisualGiB, 1);
            // B: 400 MiB -> 700 MiB (+300 MiB, +75%) -> passes default rel rule
            TestAddSnapNode(oldS, oRoot, L"RelGrow.bin", true, 400ULL * kVisualMiB, 1);
            // C: 2 GiB -> 2.4 GiB (+400 MiB, +20%) -> fails default
            TestAddSnapNode(oldS, oRoot, L"FailPct.bin", true, 2ULL * kVisualGiB, 1);
            // D: 100 MiB -> 300 MiB (+200 MiB, +200%) -> fails default (<256 MiB)
            TestAddSnapNode(oldS, oRoot, L"FailMin.bin", true, 100ULL * kVisualMiB, 1);
            // F: 2 GiB -> 500 MiB (-1.5 GiB, -75%) -> shrink hotspot
            TestAddSnapNode(oldS, oRoot, L"Shrink.bin", true, 2ULL * kVisualGiB, 1);
            TestRecalcBottomUp(oldS);

            newS.rootPath = L"c:/";
            newS.timestampUnix = 1700086400ULL;
            uint32_t nRoot = TestAddSnapNode(newS, kInvalidNode, newS.rootPath, false, 0, 0);
            TestAddSnapNode(newS, nRoot, L"AbsGrow.bin", true, 11ULL * kVisualGiB + 128ULL * kVisualMiB, 1);
            TestAddSnapNode(newS, nRoot, L"RelGrow.bin", true, 700ULL * kVisualMiB, 1);
            TestAddSnapNode(newS, nRoot, L"FailPct.bin", true, 2ULL * kVisualGiB + 400ULL * kVisualMiB, 1);
            TestAddSnapNode(newS, nRoot, L"FailMin.bin", true, 300ULL * kVisualMiB, 1);
            TestAddSnapNode(newS, nRoot, L"Shrink.bin", true, 500ULL * kVisualMiB, 1);
            // E: Added nested Docker file (+3 GiB) -> parent dirs must pass through to file
            uint32_t nUsers = TestAddSnapNode(newS, nRoot, L"Users", false, 0, 0);
            uint32_t nDocker = TestAddSnapNode(newS, nUsers, L"Docker", false, 0, 0);
            TestAddSnapNode(newS, nDocker, L"docker_data.vhdx", true, 3ULL * kVisualGiB, 1);
            TestRecalcBottomUp(newS);
        };

        SpaceSnapshot oldS, newS;
        buildPair(oldS, newS);
        GrowthReport rep = AnalyzeGrowth(oldS, newS);
        if (!rep.valid) {
            error = "expected valid growth report";
            return false;
        }

        auto hasName = [&](const std::vector<GrowthHotspot>& list, const std::wstring& sub) {
            for (const auto& h : list) {
                if (h.relativePath.find(sub) != std::wstring::npos) return true;
            }
            return false;
        };

        if (!hasName(rep.growthHotspots, L"AbsGrow.bin") ||
            !hasName(rep.growthHotspots, L"RelGrow.bin") ||
            !hasName(rep.growthHotspots, L"docker_data.vhdx")) {
            error = "missing expected default growth hotspots";
            return false;
        }
        if (hasName(rep.growthHotspots, L"FailPct.bin") || hasName(rep.growthHotspots, L"FailMin.bin")) {
            error = "unexpected item passed default growth threshold";
            return false;
        }
        if (!hasName(rep.shrinkHotspots, L"Shrink.bin")) {
            error = "missing expected shrink hotspot";
            return false;
        }
        // Ensure deduplication: no ancestor/descendant pair in growthHotspots
        for (size_t i = 0; i < rep.growthHotspots.size(); ++i) {
            for (size_t j = i + 1; j < rep.growthHotspots.size(); ++j) {
                uint32_t ia = rep.growthHotspots[i].diffNodeIdx;
                uint32_t ib = rep.growthHotspots[j].diffNodeIdx;
                if (IsDiffAncestorOf(rep.diff, ia, ib) || IsDiffAncestorOf(rep.diff, ib, ia)) {
                    error = "growth hotspots contain ancestor/descendant duplicate";
                    return false;
                }
            }
        }
        // Verify DiffTree treemap layout works cleanly
        TreemapLayout diffLay = BuildTreemapLayout(rep.diff, 0, {900.0f, 500.0f, 32, 100.0f});
        if (!CheckLayoutInvariants(diffLay, rep.diff.nodes[0].newBytes, error, "diff_treemap")) {
            return false;
        }

        // Custom threshold makes FailMin.bin qualify
        GrowthThresholds custom;
        custom.absoluteBytes = 150ULL * kVisualMiB;
        custom.relativeMinBytes = 50ULL * kVisualMiB;
        custom.relativePercent = 10.0;
        GrowthReport repCustom = AnalyzeGrowth(oldS, newS, custom);
        if (!repCustom.valid || !hasName(repCustom.growthHotspots, L"FailMin.bin")) {
            error = "custom threshold did not activate FailMin.bin";
            return false;
        }

        // Attribution checks
        if (AttributeGrowthPath(L"C:\\Users\\a\\AppData\\Local\\Docker\\wsl\\data\\docker_data.vhdx").source != AttributionSource::Docker) {
            error = "Docker attribution failed";
            return false;
        }
        if (AttributeGrowthPath(L"C:\\Users\\a\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu\\LocalState\\ext4.vhdx").source != AttributionSource::Wsl) {
            error = "WSL attribution failed";
            return false;
        }
        if (AttributeGrowthPath(L"C:\\Users\\a\\.cache\\huggingface\\hub\\model.safetensors").source != AttributionSource::AiModelCache) {
            error = "AI attribution failed";
            return false;
        }
        if (AttributeGrowthPath(L"C:\\Users\\a\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache").source != AttributionSource::Browser) {
            error = "Browser attribution failed";
            return false;
        }
        if (AttributeGrowthPath(L"C:\\Windows\\SoftwareDistribution\\Download").source != AttributionSource::WindowsUpdate) {
            error = "Windows Update attribution failed";
            return false;
        }
        auto fallback = AttributeGrowthPath(L"E:\\CustomProjects\\MyData");
        if (fallback.source != AttributionSource::PathOnly || fallback.label != L"E:\\CustomProjects\\MyData") {
            error = "PathOnly fallback attribution failed";
            return false;
        }
    }

    // 7. Baseline selector (prior/7/30/custom) & trend from metadata
    {
        const uint64_t t0 = 1704067200ULL; // 2024-01-01 00:00:00 UTC
        std::vector<SnapshotMeta> metas = {
            {L"C:\\snaps\\d0.scsnap",  L"C:\\", t0 + 0 * kSecondsPerDay,  50ULL * kVisualGiB, 100, 1000},
            {L"C:\\snaps\\d22.scsnap", L"c:/",  t0 + 22 * kSecondsPerDay, 58ULL * kVisualGiB, 110, 1000},
            {L"C:\\snaps\\d23.scsnap", L"C:\\", t0 + 23 * kSecondsPerDay, 60ULL * kVisualGiB, 120, 1000},
            {L"C:\\snaps\\d29.scsnap", L"C:\\", t0 + 29 * kSecondsPerDay, 68ULL * kVisualGiB, 130, 1000},
            {L"C:\\snaps\\d30.scsnap", L"C:\\", t0 + 30 * kSecondsPerDay, 70ULL * kVisualGiB, 140, 1000},
            {L"C:\\snaps\\other.scsnap", L"D:\\", t0 + 15 * kSecondsPerDay, 99ULL * kVisualGiB, 50, 1000}
        };

        auto prior = SelectBaselineSnapshot(metas, L"C:\\", BaselineMode::Prior);
        if (!prior.found || prior.baseline.timestampUnix != t0 + 29 * kSecondsPerDay ||
            prior.baselineDateText.empty() || prior.currentDateText.empty() ||
            prior.baselineDateText == prior.currentDateText) {
            error = "Prior baseline selection failed";
            return false;
        }
        auto d7 = SelectBaselineSnapshot(metas, L"C:\\", BaselineMode::Days7);
        if (!d7.found || d7.baseline.timestampUnix != t0 + 23 * kSecondsPerDay) {
            error = "Days7 baseline selection failed";
            return false;
        }
        auto d30 = SelectBaselineSnapshot(metas, L"C:\\", BaselineMode::Days30);
        if (!d30.found || d30.baseline.timestampUnix != t0 + 0 * kSecondsPerDay) {
            error = "Days30 baseline selection failed";
            return false;
        }
        auto custFile = SelectBaselineSnapshot(metas, L"C:\\", BaselineMode::Custom, 0, 0, L"C:\\snaps\\d22.scsnap");
        if (!custFile.found || custFile.baseline.timestampUnix != t0 + 22 * kSecondsPerDay) {
            error = "Custom file baseline selection failed";
            return false;
        }
        auto custTs = SelectBaselineSnapshot(metas, L"C:\\", BaselineMode::Custom, 0, t0 + 22 * kSecondsPerDay + 3600);
        if (!custTs.found || custTs.baseline.timestampUnix != t0 + 22 * kSecondsPerDay) {
            error = "Custom timestamp baseline selection failed";
            return false;
        }
        auto custBad = SelectBaselineSnapshot(metas, L"C:\\", BaselineMode::Custom, 0, t0 + 30 * kSecondsPerDay);
        if (custBad.found || custBad.errorMessage.empty()) {
            error = "Custom baseline >= current must fail";
            return false;
        }

        SpaceTrend trend = BuildTrendFromMetadata(metas, L"c:/");
        if (!trend.valid || trend.points.size() != 5 ||
            trend.minBytes != 50ULL * kVisualGiB ||
            trend.maxBytes != 70ULL * kVisualGiB ||
            trend.totalDeltaBytes != static_cast<int64_t>(20ULL * kVisualGiB)) {
            error = "BuildTrendFromMetadata mismatch";
            return false;
        }
        if (trend.points[1].deltaFromPrevBytes != static_cast<int64_t>(8ULL * kVisualGiB) ||
            trend.points[4].deltaFromFirstBytes != static_cast<int64_t>(20ULL * kVisualGiB)) {
            error = "BuildTrendFromMetadata deltas mismatch";
            return false;
        }
    }

    return true;
}

} // namespace sysclean
