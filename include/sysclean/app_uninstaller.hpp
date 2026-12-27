#pragma once

#include "sysclean/types.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace sysclean {

enum class AppSourceKind : int {
    Win32Msi = 0,
    MsixAppx = 1,
    CliPackage = 2,
    OrphanVersion = 3
};

struct InstalledAppInfo {
    std::wstring uniqueId;
    std::wstring familyKey;
    std::wstring displayName;
    std::wstring packageId;
    std::wstring publisher;
    std::wstring displayVersion;
    std::wstring installDate;
    std::wstring installLocation;
    std::wstring uninstallCommand;
    std::wstring regPath;
    std::vector<std::wstring> extraRegPaths; // mirror registry keys deduplicated into this entry
    std::vector<std::wstring> extraPaths; // shims or user package data
    AppSourceKind source = AppSourceKind::Win32Msi;
    uint64_t estimatedBytes = 0;
    bool isMachineScope = false;
    bool isWow32 = false;
    bool isMsi = false;
    bool uninstallerMissing = false;
    bool isSingleFileTarget = false;
    size_t siblingVersionCount = 1;
    std::wstring groupDisplayName;
};

struct AppInventoryReport {
    double durationSeconds = 0.0;
    size_t multiVersionAppCount = 0;
    std::vector<InstalledAppInfo> apps;
};

struct OfficialUninstallResult {
    bool launched = false;
    uint32_t exitCode = 0;
    bool stillPresent = false;
    bool timedOut = false;
    bool cancelled = false;
    std::wstring message;
};

struct ForceRemoveResult {
    bool succeeded = false;
    bool abortedByPreflight = false;
    bool abortedByBackup = false;
    bool cancelled = false;
    bool timedOut = false;
    bool regBackupAttempted = false;
    bool regBackupSucceeded = false;
    size_t processesTerminated = 0;
    size_t filesRemoved = 0;
    size_t shortcutsRemoved = 0;
    bool regKeyRemoved = false;
    bool scheduledRebootDelete = false;
    uint64_t bytesReclaimed = 0;
    std::wstring regBackupFile;
    std::wstring conflictReason;
    std::wstring message;
};

enum class VersionRole : int {
    Newest = 0,
    TiedNewest = 1,
    Older = 2,
    Unknown = 3
};

struct ForcePreflightResult {
    bool safe = false;
    bool hasPathConflict = false;
    bool hasReparseConflict = false;
    bool hasRegistryConflict = false;
    bool hasUnsafePath = false;
    std::wstring conflictAppId;
    std::wstring conflictTarget;
    std::wstring reason;
};

struct BatchOldVersionPlan {
    std::wstring familyKey;
    std::wstring newestVersion;
    bool hasKnownNewest = false;
    std::vector<VersionRole> roles;
    std::vector<size_t> guardedIndices;
    std::vector<size_t> cleanableIndices;
    std::vector<std::pair<size_t, std::wstring>> skippedIndices;
};

struct MsixCommandOutcome {
    bool launched = false;
    bool timedOut = false;
    bool cancelled = false;
    uint32_t exitCode = 0;
    bool stillPresentAfter = false;
    std::wstring errorMessage;
};

struct ForceUninstallHooks {
    std::function<bool(
        const std::vector<CleanItem>&,
        const std::wstring&,
        std::wstring&,
        std::wstring&)> exportRegistryBackup;
    std::function<MsixCommandOutcome(
        const InstalledAppInfo&,
        bool allUsers,
        uint32_t timeoutMs,
        std::atomic<bool>&)> removeMsixPackage;
    std::function<bool(const std::wstring& path, std::wstring& outReason)> customReparseOrSafetyCheck;
    bool skipRealMutations = false;
    uint32_t msixTimeoutMs = 30000;
};

struct BatchLiveValidationResult {
    bool valid = false;
    std::wstring reason;
};

// Returns >0 if a is newer than b, <0 if older, 0 if equal (pre-release "-x" sorts older)
int CompareVersionStrings(const std::wstring& a, const std::wstring& b);
bool HasParseableVersion(const std::wstring& version);
std::wstring FormatExplicitRegistryPath(const std::wstring& regPath, bool isWow32);

// Pure safety validator (used by ForceManualUninstallApp & self-test)
bool IsSafeDedicatedAppDir(const std::wstring& path);

ForcePreflightResult PreflightForceUninstall(
    const InstalledAppInfo& app,
    const std::vector<InstalledAppInfo>& fullInventory,
    const ForceUninstallHooks* hooks = nullptr);

// Lightweight version-only classification for UI rendering (no filesystem I/O or inventory traversal)
BatchOldVersionPlan PlanBatchVersionsOnly(const std::vector<InstalledAppInfo>& familyMembers);

BatchOldVersionPlan PlanBatchOldVersionCleanup(
    const std::vector<InstalledAppInfo>& familyMembers,
    const std::vector<InstalledAppInfo>& fullInventory,
    const ForceUninstallHooks* hooks = nullptr);

BatchLiveValidationResult ValidateBatchTargetInLiveInventory(
    const InstalledAppInfo& target,
    const std::vector<InstalledAppInfo>& plannedBatchTargets,
    const std::vector<InstalledAppInfo>& liveInventory);

AppInventoryReport ScanAllInstalledApps(std::atomic<bool>& cancelFlag);
OfficialUninstallResult RunOfficialUninstall(
    const InstalledAppInfo& app,
    std::atomic<bool>& cancelFlag,
    const ForceUninstallHooks* hooks = nullptr);
ForceRemoveResult ForceManualUninstallApp(
    const InstalledAppInfo& app,
    const std::wstring& backupDir,
    std::atomic<bool>& cancelFlag);
ForceRemoveResult ForceManualUninstallApp(
    const InstalledAppInfo& app,
    const std::wstring& backupDir,
    const std::vector<InstalledAppInfo>& fullInventory,
    std::atomic<bool>& cancelFlag,
    const ForceUninstallHooks* hooks = nullptr);
ScanReport ScanPostUninstallResidue(const InstalledAppInfo& app, std::atomic<bool>& cancelFlag);

std::string AppInventoryToJson(const AppInventoryReport& report, const std::wstring& filterKeyword = L"");

} // namespace sysclean
