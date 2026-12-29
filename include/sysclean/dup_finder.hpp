#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace sysclean {

struct LargeFileEntry {
    std::wstring path;
    uint64_t sizeBytes = 0;
    uint64_t lastModifiedUnix = 0;
    bool selected = false;
};

struct DuplicateFileItem {
    std::wstring path;
    uint64_t lastModifiedUnix = 0;
    bool isOriginal = false;
    bool isProgramAsset = false;
    bool selected = false;
    // Report-only protection; never relax this just to widen scan coverage.
    bool cleanupProtected = true;
    uint32_t volumeSerial = 0;
    uint64_t fileIndex = 0;
    uint64_t writeTimeRaw = 0;
    uint64_t creationTimeRaw = 0;
};

struct DuplicateGroup {
    uint64_t fileSizeBytes = 0;
    std::string sha256Hex;
    std::vector<DuplicateFileItem> files;
    // Only explicit content verification can set this. Size candidates are
    // not confirmed duplicates and must never enter a cleanup plan.
    bool contentVerified = false;

    uint64_t WastedBytes() const {
        return contentVerified && files.size() > 1 ? fileSizeBytes * (files.size() - 1) : 0;
    }

    uint64_t SelectedBytes() const {
        uint64_t sum = 0;
        if (!contentVerified) return 0;
        for (const auto& f : files) {
            if (f.selected && !f.cleanupProtected && !f.isOriginal && !f.isProgramAsset) sum += fileSizeBytes;
        }
        return sum;
    }
};

struct DupScanOptions {
    uint64_t minFileSizeBytes = 10ULL * 1024 * 1024; // 10 MB default
    size_t maxLargeFiles = 200;
    size_t maxDuplicateGroups = 500;
    bool excludeProgramDirs = false;
    // Safe-by-default size-based metadata candidates. Set false only after
    // clearly informing the user that selected files' content will be read.
    bool metadataOnly = true;
    uint64_t maxEntries = 2000000;
    size_t maxCandidates = 250000;
    unsigned maxDepth = 128;
    unsigned maxElapsedSeconds = 1800;
};

struct DupScanProgress {
    std::wstring stage;
    std::wstring currentPath;
    uint64_t filesScanned = 0;
    uint64_t candidateFiles = 0;
    uint64_t hashedFiles = 0;
    double progress01 = 0.0;
};

struct DupScanReport {
    std::wstring rootPath;
    uint64_t totalFilesScanned = 0;
    uint64_t hardlinksSkipped = 0;
    uint64_t protectedDirsSkipped = 0;
    double durationSeconds = 0.0;
    std::vector<LargeFileEntry> topLargeFiles;
    std::vector<DuplicateGroup> duplicateGroups;
    bool metadataOnly = true;  // effective mode, not merely the requested mode
    bool complete = false;     // false if denied, skipped by safety, cancelled or truncated
    bool cancelled = false;
    bool truncated = false;
    bool policyAvailable = false;
    uint64_t directoriesScanned = 0;
    uint64_t permissionErrors = 0;
    uint64_t scanErrors = 0;
    uint64_t reparseOrCloudSkipped = 0;
    uint64_t crossVolumeSkipped = 0;
    uint64_t depthSkipped = 0;
    uint64_t contentFilesRead = 0;
    uint64_t contentReadErrors = 0;
    uint64_t protectedContentSkipped = 0;
    bool largeResultsLimited = false;
    bool groupsLimited = false;
    std::wstring errorMessage;
    uint32_t rootVolumeSerial = 0;
    uint64_t rootFileIndex = 0;

    uint64_t TotalWastedBytes() const {
        uint64_t sum = 0;
        for (const auto& g : duplicateGroups) sum += g.WastedBytes();
        return sum;
    }

    uint64_t TotalSelectedBytes() const {
        if (metadataOnly || !policyAvailable || !complete) return 0;
        uint64_t sum = 0;
        for (const auto& g : duplicateGroups) sum += g.SelectedBytes();
        return sum;
    }

    size_t TotalSelectedCount() const {
        if (metadataOnly || !policyAvailable || !complete) return 0;
        size_t cnt = 0;
        for (const auto& g : duplicateGroups) {
            if (!g.contentVerified) continue;
            for (const auto& f : g.files) {
                if (f.selected && !f.cleanupProtected && !f.isOriginal && !f.isProgramAsset) ++cnt;
            }
        }
        return cnt;
    }
};

struct LockingProcessInfo {
    uint32_t pid = 0;
    uint64_t processStartTime = 0;
    std::wstring appName;
    std::wstring imagePath;
    std::wstring serviceShortName;
    bool isCriticalSystem = false;
    bool canTerminate = false;
};

using DupProgressCallback = std::function<void(const DupScanProgress&)>;

bool IsProgramAssetPath(const std::wstring& fullPath);

// Revalidates the current path, root/ancestor capability and historical
// identity without reading content. This is a preflight, not an atomic
// guarantee that a later path-based Shell operation sees the same object.
bool ValidateDuplicateMemberForCleanup(const DupScanReport& report,
    const DuplicateGroup& group, const DuplicateFileItem& file);

DupScanReport ScanDuplicatesAndLargeFiles(
    const std::wstring& rootPath,
    const DupScanOptions& options,
    std::atomic<bool>& cancelFlag,
    DupProgressCallback onProgress = nullptr);

std::string DupReportToJson(const DupScanReport& report);

std::vector<LockingProcessInfo> InspectLockingProcesses(
    const std::wstring& targetPath,
    std::wstring& outError);

bool TerminateLockingProcess(uint32_t pid, std::wstring& outError, uint64_t expectedStartTime = 0);

} // namespace sysclean
