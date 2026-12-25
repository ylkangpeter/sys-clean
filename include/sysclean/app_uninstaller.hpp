#pragma once

#include "sysclean/types.hpp"

#include <atomic>
#include <cstdint>
#include <string>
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
    std::wstring message;
};

struct ForceRemoveResult {
    bool succeeded = false;
    size_t processesTerminated = 0;
    size_t filesRemoved = 0;
    size_t shortcutsRemoved = 0;
    bool regKeyRemoved = false;
    bool scheduledRebootDelete = false;
    uint64_t bytesReclaimed = 0;
    std::wstring regBackupFile;
    std::wstring message;
};

// Returns >0 if a is newer than b, <0 if older, 0 if equal (pre-release "-x" sorts older)
int CompareVersionStrings(const std::wstring& a, const std::wstring& b);

// Pure safety validator (used by ForceManualUninstallApp & self-test)
bool IsSafeDedicatedAppDir(const std::wstring& path);

AppInventoryReport ScanAllInstalledApps(std::atomic<bool>& cancelFlag);
OfficialUninstallResult RunOfficialUninstall(const InstalledAppInfo& app, std::atomic<bool>& cancelFlag);
ForceRemoveResult ForceManualUninstallApp(
    const InstalledAppInfo& app,
    const std::wstring& backupDir,
    std::atomic<bool>& cancelFlag);
ScanReport ScanPostUninstallResidue(const InstalledAppInfo& app, std::atomic<bool>& cancelFlag);

std::string AppInventoryToJson(const AppInventoryReport& report, const std::wstring& filterKeyword = L"");

} // namespace sysclean
