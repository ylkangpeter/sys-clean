#pragma once

#include "sysclean/types.hpp"

#include <atomic>
#include <set>
#include <string>

namespace sysclean {

class Engine {
public:
    static bool IsRunningAsAdmin();
    static std::wstring DefaultBackupDirectory();

    ScanReport Scan(
        std::atomic<bool>& cancelFlag,
        ProgressCallback onProgress = nullptr,
        const std::set<CategoryId>& filterCategories = {},
        DetailedProgressCallback onDetailedProgress = nullptr);

    CleanReport Clean(
        ScanReport& report,
        const CleanOptions& options,
        std::atomic<bool>& cancelFlag,
        ProgressCallback onProgress = nullptr,
        DetailedProgressCallback onDetailedProgress = nullptr);

    static std::string ToJson(const ScanReport& report);
    static std::string ToJson(const CleanReport& report);
};

// Isolated sandbox end-to-end verification suite.
int RunSelfTest(std::string* outLog = nullptr);
int RunIntegrationSelfTest(std::string* outLog = nullptr);
// Synthetic duplicate metadata regression, no live scans or recycle operations.
int RunMetadataSelfTest(std::string* outLog = nullptr);

} // namespace sysclean
