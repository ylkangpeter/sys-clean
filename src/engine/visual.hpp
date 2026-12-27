#pragma once

#include "sysclean/space_diff.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace sysclean {

constexpr uint64_t kVisualMiB = 1024ULL * 1024ULL;
constexpr uint64_t kVisualGiB = 1024ULL * 1024ULL * 1024ULL;

// ---------- Classification & Visual Types ----------

enum class VisualItemKind : uint8_t {
    Directory = 0,
    File = 1,
    SmallFilesGroup = 2,
    OtherGroup = 3
};

enum class VisualFileCategory : uint8_t {
    Unknown = 0,
    Video = 1,
    Audio = 2,
    Image = 3,
    Archive = 4,
    Document = 5,
    Code = 6,
    Executable = 7,
    DiskImage = 8,
    Database = 9,
    Log = 10,
    Package = 11
};

VisualFileCategory ClassifyFileExtension(std::wstring_view fileNameOrPath);
const wchar_t* FileCategoryLabel(VisualFileCategory category);
const wchar_t* VisualItemKindLabel(VisualItemKind kind);

// ---------- Squarified Treemap (Single Visible Level) ----------

struct VisualRect {
    float x = 0.0f;
    float y = 0.0f;
    float w = 0.0f;
    float h = 0.0f;

    bool IsValid() const { return w > 0.0f && h > 0.0f; }
    float Area() const { return IsValid() ? (w * h) : 0.0f; }
    bool Contains(float px, float py) const {
        return IsValid() && px >= x && px < (x + w) && py >= y && py < (y + h);
    }
};

struct TreemapOptions {
    float width = 800.0f;
    float height = 500.0f;
    uint32_t maxRectangles = 48;    // Hard cap on returned rectangles (including grouped bucket)
    float minRectAreaPx = 120.0f;   // Items whose ideal area is below this are grouped into OtherGroup
};

struct TreemapItem {
    uint32_t nodeIdx = kInvalidNode;       // Navigable ID in source SpaceSnapshot/DiffTree (kInvalidNode if grouped)
    uint32_t parentIdx = kInvalidNode;
    VisualItemKind kind = VisualItemKind::Directory;
    VisualFileCategory fileCategory = VisualFileCategory::Unknown;
    DiffStatus diffStatus = DiffStatus::Same;
    bool navigable = false;                // True when UI may drill into nodeIdx
    bool isGrouped = false;                // True for SmallFilesGroup / OtherGroup
    uint32_t groupedMemberCount = 0;       // Count of children/files folded into this bucket
    uint64_t bytes = 0;
    uint64_t oldBytes = 0;                 // Populated when built from DiffTree
    int64_t deltaBytes = 0;                // Populated when built from DiffTree
    uint32_t fileCount = 0;
    double shareRatio = 0.0;               // bytes / totalBytes in [0, 1]
    VisualRect rect;                       // Exact non-overlapping layout rectangle
    std::wstring label;
    std::wstring fullPath;
    std::wstring tooltip;
};

struct TreemapLayout {
    uint32_t parentNodeIdx = kInvalidNode;
    std::wstring parentPath;
    float width = 0.0f;
    float height = 0.0f;
    uint64_t totalBytes = 0;
    uint64_t smallFilesBytes = 0;
    uint32_t smallFilesCount = 0;
    uint64_t otherGroupedBytes = 0;
    uint32_t otherGroupedItems = 0;
    uint64_t unaccountedBytes = 0;         // Gap when parent.totalBytes > sum(children + smallFilesBytes)
    std::vector<TreemapItem> items;
    std::vector<uint32_t> breadcrumbs;     // Root -> ... -> parentNodeIdx

    // Returns index into items, or -1 if no rectangle contains (px, py).
    int HitTest(float px, float py) const;
};

TreemapLayout BuildTreemapLayout(
    const SpaceSnapshot& snap,
    uint32_t parentNodeIdx,
    const TreemapOptions& opts = {});

TreemapLayout BuildTreemapLayout(
    const DiffTree& diff,
    uint32_t parentNodeIdx,
    const TreemapOptions& opts = {});

// ---------- Subtree Top-100 Large File & Type Stats ----------

struct FileTypeStat {
    VisualFileCategory category = VisualFileCategory::Unknown;
    bool isUnknownSmallBucket = false;     // True for aggregated small/untracked files bucket
    std::wstring label;
    uint64_t bytes = 0;
    uint32_t fileCount = 0;
    double shareRatio = 0.0;
};

struct VisualLargeFile {
    uint32_t nodeIdx = kInvalidNode;
    std::wstring name;
    std::wstring fullPath;
    std::wstring relativePath;
    VisualFileCategory category = VisualFileCategory::Unknown;
    uint64_t bytes = 0;
    double shareRatio = 0.0;
};

struct SubtreeFileStats {
    uint32_t rootNodeIdx = 0;
    std::wstring rootPath;
    uint64_t totalBytes = 0;
    uint32_t totalFiles = 0;
    uint64_t trackedLargeFileBytes = 0;
    uint32_t trackedLargeFileCount = 0;
    uint64_t unknownSmallBytes = 0;
    uint32_t unknownSmallFiles = 0;
    bool hasUnknownSmallBucket = false;
    std::vector<VisualLargeFile> topLargeFiles; // Sorted desc by bytes, capped to maxTopFiles (default 100)
    std::vector<FileTypeStat> typeStats;       // Sorted desc by bytes; sum(bytes) == totalBytes
};

SubtreeFileStats ComputeSubtreeFileStats(
    const SpaceSnapshot& snap,
    uint32_t subtreeNodeIdx = 0,
    size_t maxTopFiles = 100);

// ---------- Growth Analysis & Attribution ----------

struct GrowthThresholds {
    uint64_t absoluteBytes = 1ULL * kVisualGiB;      // Rule A: |delta| >= 1 GiB
    uint64_t relativeMinBytes = 256ULL * kVisualMiB; // Rule B: |delta| >= 256 MiB AND
    double relativePercent = 50.0;                   //         |delta| / oldBytes >= 50%
    bool includeAddedAsRelative = true;              // Added items (oldBytes == 0) >= relativeMinBytes qualify
    size_t maxHotspots = 20;
    double passThroughRatio = 0.80;                  // Parent skipped if a qualifying child explains >= ratio of delta
};

enum class AttributionSource : uint8_t {
    PathOnly = 0,
    Docker = 1,
    Wsl = 2,
    AiModelCache = 3,
    Browser = 4,
    WindowsUpdate = 5,
    DevPackageCache = 6,
    IdeAndEditor = 7,
    VirtualMachine = 8,
    GamePlatform = 9,
    MessagingApp = 10,
    SystemRestore = 11,
    TempAndLogs = 12,
    Downloads = 13
};

struct HotspotAttribution {
    AttributionSource source = AttributionSource::PathOnly;
    std::wstring label;       // Source name (e.g. L"Docker") or actualPath when PathOnly
    std::wstring detail;      // Matched rule hint or L"按实际路径归因"
    std::wstring actualPath;
};

HotspotAttribution AttributeGrowthPath(const std::wstring& fullPath);
const wchar_t* AttributionSourceLabel(AttributionSource source);

bool MeetsGrowthThreshold(
    uint64_t oldBytes,
    uint64_t newBytes,
    int64_t deltaBytes,
    const GrowthThresholds& thresholds,
    bool& outMetAbsolute,
    bool& outMetRelative);

struct GrowthHotspot {
    uint32_t diffNodeIdx = kInvalidNode;
    DiffStatus status = DiffStatus::Same;
    bool isFile = false;
    bool isSmallFilesAggregate = false;
    bool isNew = false;                    // True when oldBytes == 0 && newBytes > 0
    bool metAbsoluteRule = false;
    bool metRelativeRule = false;
    uint64_t oldBytes = 0;
    uint64_t newBytes = 0;
    int64_t deltaBytes = 0;
    double growthPercent = 0.0;            // Magnitude % relative to oldBytes (0 when isNew)
    std::wstring relativePath;
    std::wstring fullPath;
    HotspotAttribution attribution;
};

struct AttributionSummary {
    AttributionSource source = AttributionSource::PathOnly;
    std::wstring label;
    int64_t netDeltaBytes = 0;
    uint64_t growthBytes = 0;
    uint64_t shrinkBytes = 0;
    uint32_t hotspotCount = 0;
};

struct GrowthReport {
    bool valid = false;
    std::wstring errorMessage;
    std::wstring normalizedRootPath;
    GrowthThresholds thresholds;
    uint64_t oldTimestampUnix = 0;
    uint64_t newTimestampUnix = 0;
    uint64_t elapsedSeconds = 0;
    uint64_t oldTotalBytes = 0;
    uint64_t newTotalBytes = 0;
    int64_t totalDeltaBytes = 0;
    double totalGrowthPercent = 0.0;
    DiffTree diff;
    std::vector<GrowthHotspot> growthHotspots;         // Deduplicated, ranked desc by deltaBytes
    std::vector<GrowthHotspot> shrinkHotspots;         // Deduplicated, ranked desc by |deltaBytes|
    std::vector<AttributionSummary> attributionTotals; // Aggregated from deduplicated hotspots
};

// Validates identical normalized rootPath and timestamp ordering (0 rejected, new <= old rejected).
GrowthReport AnalyzeGrowth(
    const SpaceSnapshot& oldSnap,
    const SpaceSnapshot& newSnap,
    const GrowthThresholds& thresholds = {});

// ---------- Baseline Selector & Trend from Metadata ----------

enum class BaselineMode : uint8_t {
    Prior = 0,
    Days7 = 1,
    Days30 = 2,
    Custom = 3
};

struct BaselineSelection {
    bool found = false;
    BaselineMode mode = BaselineMode::Prior;
    SnapshotMeta baseline;
    SnapshotMeta current;
    uint64_t targetTimestampUnix = 0;
    int64_t actualSpanSeconds = 0;
    int64_t offsetFromTargetSeconds = 0;
    std::wstring baselineDateText;     // YYYY-MM-DD HH:MM (actual local date)
    std::wstring currentDateText;      // YYYY-MM-DD HH:MM (actual local date)
    std::wstring summary;
    std::wstring errorMessage;
};

struct TrendPoint {
    uint64_t timestampUnix = 0;
    std::wstring dateText;             // YYYY-MM-DD HH:MM
    std::wstring shortDateText;        // MM-DD
    uint64_t totalBytes = 0;
    uint64_t totalFiles = 0;
    int64_t deltaFromPrevBytes = 0;
    int64_t deltaFromFirstBytes = 0;
    std::wstring filePath;
};

struct SpaceTrend {
    std::wstring rootPath;
    bool valid = false;
    std::vector<TrendPoint> points;    // Chronological ascending (oldest -> newest)
    uint64_t minBytes = 0;
    uint64_t maxBytes = 0;
    int64_t totalDeltaBytes = 0;
    int64_t averageBytesPerDay = 0;
    std::wstring summary;
    std::wstring errorMessage;
};

std::wstring FormatUnixDateTime(uint64_t unixSec);
std::wstring FormatUnixDate(uint64_t unixSec);

BaselineSelection SelectBaselineSnapshot(
    const std::vector<SnapshotMeta>& snapshots,
    const std::wstring& targetRootPath,
    BaselineMode mode,
    uint64_t currentTimestampUnix = 0,
    uint64_t customTargetUnix = 0,
    const std::wstring& customFilePath = L"");

SpaceTrend BuildTrendFromMetadata(
    const std::vector<SnapshotMeta>& snapshots,
    const std::wstring& targetRootPath);

// ---------- Regression Self-Test ----------

bool TestVisual(std::string& error);

} // namespace sysclean
