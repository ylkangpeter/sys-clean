#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace sysclean {

constexpr uint32_t kInvalidNode = 0xFFFFFFFFu;

struct SnapshotOptions {
    uint64_t largeFileThresholdBytes = 8ULL * 1024 * 1024; // 8 MB default
    uint32_t maxNodes = 1500000;
    uint32_t maxLargeFilesPerDir = 64;
    uint32_t threadCount = 0; // 0 = auto (clamped 4..12)
};

#pragma pack(push, 1)
struct SnapNode {
    uint32_t nameOffset = 0;
    uint32_t nameLen = 0;
    uint32_t parentIdx = kInvalidNode;
    uint32_t firstChildIdx = kInvalidNode;
    uint32_t nextSiblingIdx = kInvalidNode;
    uint32_t flags = 0; // bit 0 (1) = isFile
    uint64_t totalBytes = 0;
    uint64_t smallFilesBytes = 0;
    uint32_t totalFiles = 0;
    uint32_t smallFilesCount = 0;

    bool IsFile() const { return (flags & 1u) != 0; }
};
#pragma pack(pop)

struct SpaceSnapshot {
    std::wstring filePath;
    std::wstring rootPath;
    uint64_t timestampUnix = 0;
    uint64_t largeFileThresholdBytes = 8ULL * 1024 * 1024;
    std::vector<SnapNode> nodes; // index 0 is always root
    std::string stringPool;

    std::string_view NodeNameUtf8(uint32_t idx) const;
    std::wstring NodeNameWide(uint32_t idx) const;
    std::wstring BuildNodeFullPath(uint32_t idx) const;
};

struct SnapshotMeta {
    std::wstring filePath;
    std::wstring rootPath;
    uint64_t timestampUnix = 0;
    uint64_t rootTotalBytes = 0;
    uint64_t rootTotalFiles = 0;
    uint64_t snapshotFileBytes = 0;
};

enum class DiffStatus : uint8_t {
    Same = 0,
    Grew = 1,
    Shrank = 2,
    Added = 3,
    Removed = 4
};

struct DiffNode {
    std::wstring name;
    uint32_t parentIdx = kInvalidNode;
    std::vector<uint32_t> children;
    bool isFile = false;
    bool isSmallFilesAggregate = false;
    DiffStatus status = DiffStatus::Same;
    uint64_t oldBytes = 0;
    uint64_t newBytes = 0;
    int64_t deltaBytes = 0;
    uint32_t oldFiles = 0;
    uint32_t newFiles = 0;
    int64_t deltaFiles = 0;
};

struct DiffHotspot {
    uint32_t diffNodeIdx = 0;
    std::wstring relativePath;
    int64_t deltaBytes = 0;
    uint64_t newBytes = 0;
};

struct DiffTree {
    std::wstring rootPath;
    uint64_t oldTimestampUnix = 0;
    uint64_t newTimestampUnix = 0;
    bool hasBaseline = false;
    std::vector<DiffNode> nodes; // index 0 is root
    std::vector<DiffHotspot> topGrowthHotspots;
    std::vector<DiffHotspot> topShrinkHotspots;

    std::wstring BuildFullPath(uint32_t diffIdx) const;
    std::wstring BuildRelativePath(uint32_t diffIdx) const;
    std::vector<uint32_t> BuildBreadcrumbChain(uint32_t diffIdx) const;
};

struct SpaceScanProgress {
    uint64_t dirsScanned = 0;
    uint64_t filesScanned = 0;
    uint64_t bytesScanned = 0;
    std::wstring currentDir;
};

using SpaceProgressCallback = std::function<void(const SpaceScanProgress&)>;

std::wstring DefaultSnapshotDirectory();
std::wstring NormalizeSnapshotRootPath(const std::wstring& path);
std::wstring FormatUnixTimestampShort(uint64_t unixSec);
std::wstring FormatSignedBytes(int64_t deltaBytes);

SpaceSnapshot CaptureSpaceSnapshot(
    const std::wstring& rootPath,
    const SnapshotOptions& opts,
    std::atomic<bool>& cancelFlag,
    SpaceProgressCallback onProgress = nullptr);

bool SaveSpaceSnapshot(
    SpaceSnapshot& snap,
    const std::wstring& snapshotDir,
    std::wstring& outError);

bool LoadSpaceSnapshot(
    const std::wstring& filePath,
    SpaceSnapshot& outSnap,
    std::wstring& outError);

std::vector<SnapshotMeta> ListSpaceSnapshots(
    const std::wstring& snapshotDir,
    const std::wstring& filterRootPath = L"");

DiffTree BuildSingleSnapshotView(const SpaceSnapshot& currentSnap);
DiffTree DiffSpaceSnapshots(const SpaceSnapshot& oldSnap, const SpaceSnapshot& newSnap);
std::string DiffTreeToJson(const DiffTree& diff);

} // namespace sysclean
