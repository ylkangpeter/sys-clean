#pragma once

#include "engine/policy.hpp"
#include "sysclean/types.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace sysclean {

constexpr int kDevOldLogDays = 30;
constexpr int kDevDefaultProjectMaxDepth = 6;
constexpr size_t kDevDefaultProjectMaxDirs = 4000;
constexpr size_t kDevDefaultProjectMaxFiles = 40000;
constexpr uint32_t kDevDefaultProjectMaxDurationMs = 10000;
constexpr uint32_t kDevDefaultWslTimeoutMs = 20000;

enum class DevScope : int {
    Windows = 0,
    Wsl = 1,
    Project = 2
};

enum class DevToolId : int {
    Codex = 0,
    Agy = 1,
    ClaudeCode = 2,
    Cursor = 3,
    Antigravity = 4,
    VsCode = 5,
    JetBrains = 6,
    Pip = 7,
    Uv = 8,
    Conda = 9,
    Npm = 10,
    Pnpm = 11,
    Yarn = 12,
    Cargo = 13,
    Go = 14,
    Gradle = 15,
    Maven = 16,
    Docker = 17,
    Project = 18,
    Count = 19
};

enum class DevItemKind : int {
    CacheDirectory = 0,
    OldLogFile = 1,
    OldLogDirectory = 2,
    ProjectDependencies = 3,
    BuildArtifacts = 4,
    VirtualEnv = 5,
    ModelData = 6,
    DockerReclaimable = 7,
    LocalRepositoryReport = 8
};

enum class DevCleanStatus : int {
    Cleaned = 0,
    Recycled = 1,
    SkippedUnselected = 2,
    SkippedReportOnly = 3,
    SkippedPolicyBlocked = 4,
    SkippedUnsafePath = 5,
    SkippedUnconfirmedWsl = 6,
    SkippedNotFound = 7,
    SkippedLocked = 8,
    SkippedUnsupported = 9,
    Cancelled = 10,
    Failed = 11
};

struct DevTarget {
    std::wstring id;
    DevToolId tool = DevToolId::Project;
    std::wstring toolName;
    DevScope scope = DevScope::Windows;
    DevItemKind kind = DevItemKind::CacheDirectory;
    std::wstring distro;
    std::wstring path;
    std::wstring categoryLabel;
    std::wstring detail;
    uint64_t sizeBytes = 0;
    size_t fileCount = 0;
    uint64_t lastModifiedUnix = 0;
    bool canClean = false;
    bool reportOnly = false;
    bool blockedByPolicy = false;
    std::wstring blockedReason;
    bool isDirectory = false;
    bool isOldLog = false;
    int minAgeDays = 0;
    bool selected = false;
    bool cleaned = false;
    bool requiresExplicitConfirm = false;
    std::wstring validationToken;
    CleanItem scannedItem;
};

struct DevToolGroup {
    DevToolId tool = DevToolId::Project;
    DevScope scope = DevScope::Windows;
    std::wstring distro;
    std::wstring title;
    std::wstring subtitle;
    bool expanded = false;
    uint64_t cleanableBytes = 0;
    uint64_t reportOnlyBytes = 0;
    uint64_t blockedBytes = 0;
    size_t itemCount = 0;
    size_t cleanableCount = 0;
    size_t reportOnlyCount = 0;
    std::vector<DevTarget> items;

    uint64_t SelectedBytes() const;
    size_t SelectedCount() const;
    bool HasSelectedWsl() const;
    // 0 = none, 1 = partial, 2 = all selectable items selected
    int CheckState() const;
};

struct DevProgress {
    std::wstring phase;
    std::wstring currentTarget;
    double progress01 = 0.0;
    uint64_t liveBytes = 0;
};

using DevProgressCallback = std::function<void(const DevProgress&)>;

using DevWslCommandFn = std::function<bool(
    const std::wstring& distroName,
    const std::string& shellCmd,
    std::string& outStdout,
    std::string& outStderr,
    const std::atomic<bool>& cancelFlag,
    uint32_t timeoutMs)>;

using DevWslListDistrosFn = std::function<std::vector<std::wstring>()>;

using DevHistoryRecordFn = std::function<void(
    const std::wstring& action,
    const std::wstring& target,
    const std::wstring& status,
    uint64_t count,
    uint64_t freed,
    uint64_t recycled,
    const std::wstring& detail,
    const std::wstring& backup)>;

struct DevScanOptions {
    bool scanWindows = true;
    // WSL scanning is strictly user-triggered (default false).
    bool scanWsl = false;
    // Empty means auto-discover running distros when scanWsl is true.
    std::vector<std::wstring> wslDistros;
    // Optional user-selected project root for bounded report-only inspection.
    std::wstring projectRoot;
    // Minimum age in days for log deletion eligibility (clamped to >= kDevOldLogDays).
    int oldLogDays = kDevOldLogDays;
    int projectMaxDepth = kDevDefaultProjectMaxDepth;
    size_t projectMaxDirs = kDevDefaultProjectMaxDirs;
    size_t projectMaxFiles = kDevDefaultProjectMaxFiles;
    uint32_t projectMaxDurationMs = kDevDefaultProjectMaxDurationMs;
    uint32_t wslTimeoutMs = kDevDefaultWslTimeoutMs;
    bool includeDockerReport = true;

    // Optional overrides for isolated tests / custom environments.
    std::wstring overrideUserProfile;
    std::wstring overrideLocalAppData;
    std::wstring overrideRoamingAppData;
    const ProtectionPolicy* policy = nullptr;
    DevWslCommandFn wslExecFn = nullptr;
    DevWslListDistrosFn wslListDistrosFn = nullptr;
};

struct DevScanResult {
    std::vector<DevToolGroup> groups;
    std::vector<std::wstring> scannedDistros;
    std::vector<std::wstring> notes;
    std::vector<std::wstring> warnings;
    uint64_t totalCleanableBytes = 0;
    uint64_t totalReportOnlyBytes = 0;
    uint64_t totalBlockedBytes = 0;
    size_t totalItemCount = 0;
    size_t dedupedCount = 0;
    bool projectLimitHit = false;
    bool cancelled = false;
    double durationSeconds = 0.0;

    void RecalculateTotals();
    uint64_t TotalSelectedBytes() const;
    size_t TotalSelectedCount() const;
    bool HasSelectedWsl() const;
    std::wstring FormatSummary() const;
};

struct DevCleanItemResult {
    std::wstring id;
    std::wstring toolName;
    DevScope scope = DevScope::Windows;
    std::wstring distro;
    std::wstring path;
    DevCleanStatus status = DevCleanStatus::SkippedUnselected;
    uint64_t bytesHandled = 0;
    std::wstring message;
};

struct DevCleanOptions {
    // WSL deletion always requires explicit confirmation by the UI caller.
    bool confirmWslClean = false;
    bool dryRun = false;
    // Enforced floor is kDevOldLogDays (30).
    int oldLogDays = kDevOldLogDays;
    uint32_t wslTimeoutMs = 30000;
    // Optional confirmation callback invoked once before executing WSL items.
    std::function<bool(const std::vector<DevTarget>& wslTargets)> wslConfirmCallback = nullptr;

    // Optional overrides for isolated tests / custom environments.
    const ProtectionPolicy* policy = nullptr;
    DevWslCommandFn wslExecFn = nullptr;
    DevHistoryRecordFn historyRecordFn = nullptr;
    std::wstring overrideUserProfile;
    std::wstring overrideLocalAppData;
    std::wstring overrideRoamingAppData;
};

struct DevCleanResult {
    std::vector<DevCleanItemResult> items;
    uint64_t bytesRecycled = 0;
    uint64_t bytesWslFreed = 0;
    size_t itemsRecycled = 0;
    size_t itemsWslCleaned = 0;
    size_t itemsSkippedPolicy = 0;
    size_t itemsSkippedUnsafe = 0;
    size_t itemsSkippedReportOnly = 0;
    size_t itemsSkippedUnconfirmed = 0;
    size_t itemsSkippedLocked = 0;
    size_t itemsSkippedUnsupported = 0;
    size_t itemsSkippedNotFound = 0;
    size_t errorsCount = 0;
    bool cancelled = false;
    double durationSeconds = 0.0;
    std::vector<std::wstring> notes;

    std::wstring FormatSummary() const;
};

class DevEnvironmentScanner {
public:
    DevScanResult Scan(
        const DevScanOptions& options,
        std::atomic<bool>& cancelFlag,
        DevProgressCallback onProgress = nullptr) const;

    // Revalidates every selected target, applies ProtectionPolicy::Blocks,
    // cleans Windows targets via Engine::Clean (Recycle Bin ONLY), and cleans
    // WSL targets only when explicitly confirmed and matching validated safe paths.
    DevCleanResult Clean(
        DevScanResult& scanResult,
        const DevCleanOptions& options,
        std::atomic<bool>& cancelFlag,
        DevProgressCallback onProgress = nullptr) const;

    static std::vector<std::wstring> ListAvailableWslDistros();

    static std::wstring ToolDisplayName(DevToolId tool);
    static std::wstring ScopeDisplayName(DevScope scope);
    static std::wstring KindDisplayName(DevItemKind kind);
    static std::wstring StatusDisplayName(DevCleanStatus status);

    static bool IsSafeWslDistroName(std::wstring_view distro);
    static bool IsSafePosixPathSyntax(std::string_view path);
    static std::string EscapePosixSingleQuote(std::string_view s);
    static bool IsForbiddenDevPath(const std::wstring& path, DevScope scope);
    static bool IsSafeWindowsDevCachePath(
        const std::wstring& path,
        DevToolId tool,
        bool isOldLog,
        const std::wstring& userProfile = L"",
        const std::wstring& localAppData = L"",
        const std::wstring& roamingAppData = L"");
    static bool IsSafeWslDevPath(
        const std::wstring& distro,
        const std::wstring& posixPath,
        DevToolId tool,
        bool isOldLog);
};

// Isolated regression tests covering safe cache allowlists, 30-day log filtering,
// forbidden data protection, bounded project reporting, deduplication,
// ProtectionPolicy enforcement, recycle-bin Windows cleaning, WSL validation,
// explicit confirmation, cancellation, and history logging.
bool TestDevelopment(std::string& error);

} // namespace sysclean
