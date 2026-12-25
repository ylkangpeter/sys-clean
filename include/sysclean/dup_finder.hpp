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
};

struct DuplicateGroup {
    uint64_t fileSizeBytes = 0;
    std::string sha256Hex;
    std::vector<DuplicateFileItem> files;

    uint64_t WastedBytes() const {
        return files.size() > 1 ? fileSizeBytes * (files.size() - 1) : 0;
    }

    uint64_t SelectedBytes() const {
        uint64_t sum = 0;
        for (const auto& f : files) {
            if (f.selected) sum += fileSizeBytes;
        }
        return sum;
    }
};

struct DupScanOptions {
    uint64_t minFileSizeBytes = 10ULL * 1024 * 1024; // 10 MB default
    size_t maxLargeFiles = 200;
    size_t maxDuplicateGroups = 500;
    bool excludeProgramDirs = true;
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

    uint64_t TotalWastedBytes() const {
        uint64_t sum = 0;
        for (const auto& g : duplicateGroups) sum += g.WastedBytes();
        return sum;
    }

    uint64_t TotalSelectedBytes() const {
        uint64_t sum = 0;
        for (const auto& g : duplicateGroups) sum += g.SelectedBytes();
        return sum;
    }

    size_t TotalSelectedCount() const {
        size_t cnt = 0;
        for (const auto& g : duplicateGroups) {
            for (const auto& f : g.files) {
                if (f.selected) ++cnt;
            }
        }
        return cnt;
    }
};

struct LockingProcessInfo {
    uint32_t pid = 0;
    std::wstring appName;
    std::wstring imagePath;
    std::wstring serviceShortName;
    bool isCriticalSystem = false;
    bool canTerminate = false;
};

using DupProgressCallback = std::function<void(const DupScanProgress&)>;

bool IsProgramAssetPath(const std::wstring& fullPath);

DupScanReport ScanDuplicatesAndLargeFiles(
    const std::wstring& rootPath,
    const DupScanOptions& options,
    std::atomic<bool>& cancelFlag,
    DupProgressCallback onProgress = nullptr);

std::string DupReportToJson(const DupScanReport& report);

std::vector<LockingProcessInfo> InspectLockingProcesses(
    const std::wstring& targetPath,
    std::wstring& outError);

bool TerminateLockingProcess(uint32_t pid, std::wstring& outError);

} // namespace sysclean
