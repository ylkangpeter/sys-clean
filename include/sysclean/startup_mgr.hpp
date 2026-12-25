#pragma once

#include "sysclean/types.hpp"

#include <windows.h>

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

namespace sysclean {

enum class StartupChannel : int {
    RegistryRun = 0,
    StartupFolder = 1,
    ScheduledTask = 2,
    ThirdPartyService = 3
};

struct StartupItem {
    StartupChannel channel = StartupChannel::RegistryRun;
    std::wstring name;
    std::wstring command;
    std::wstring publisher;
    std::wstring location; // Reg key, folder path, task path, or service name
    std::wstring valueName; // Reg value name or .lnk filename
    bool isMachineScope = false;
    bool isWow32 = false;
    bool enabled = true;
    bool isRunning = false;
    bool fileMissing = false;
    bool isPplProtected = false;
    bool hasDenyConfigDacl = false;
};

enum class DoctorItemKind : int {
    ContextMenuHandler = 0,
    PathDeadOrDuplicate = 1,
    FirewallDeadRule = 2,
    BrokenFileAssoc = 3
};

struct RegistryDoctorItem {
    DoctorItemKind kind = DoctorItemKind::ContextMenuHandler;
    std::wstring title;
    std::wstring regPath;
    std::wstring valueName;
    std::wstring targetDetail;
    bool isDead = false;
    bool isDuplicate = false;
    bool isDisabled = false;
    bool selected = false;
};

struct InstalledAppEntry {
    std::wstring displayName;
    std::wstring publisher;
    std::wstring displayVersion;
    std::wstring installDate;
    std::wstring installLocation;
    std::wstring uninstallString;
    std::wstring regPath;
    uint64_t estimatedBytes = 0;
    bool isMachineScope = false;
    bool isWow32 = false;
};

struct StartupMgrReport {
    double durationSeconds = 0.0;
    std::vector<StartupItem> startupItems;
    std::vector<RegistryDoctorItem> doctorItems;
    std::vector<InstalledAppEntry> installedApps;
};

struct PathSanitizeResult {
    std::wstring cleanedPathValue;
    std::vector<std::wstring> removedDeadEntries;
    std::vector<std::wstring> removedDuplicateEntries;
};

StartupMgrReport ScanStartupAndComponents(std::atomic<bool>& cancelFlag);
std::vector<StartupItem> ScanStartupItems(std::atomic<bool>& cancelFlag);
bool SetStartupItemEnabled(StartupItem& item, bool enable, std::wstring& outError, bool allowClearSelfDefenseDacl = false);

// Pure Security Descriptor helpers (used by SCM self-defense handler & self-test)
bool DaclHasServiceConfigDenyAce(PSECURITY_DESCRIPTOR pSd);
bool BuildSdWithoutServiceConfigDenyAce(PSECURITY_DESCRIPTOR pInputSd, std::vector<BYTE>& outSelfRelativeSd, bool& outModified);

std::vector<RegistryDoctorItem> ScanRegistryDoctor(std::atomic<bool>& cancelFlag);
bool ToggleContextMenuHandler(RegistryDoctorItem& item, bool enable, std::wstring& outError);
bool FixRegistryDoctorItems(
    std::vector<RegistryDoctorItem>& items,
    const std::wstring& backupDir,
    std::wstring& outBackupFile,
    size_t& outFixedCount,
    std::wstring& outError);

// Pure helper for testing and live PATH sanitization
PathSanitizeResult AnalyzePathString(
    const std::wstring& rawPathValue,
    const std::function<bool(const std::wstring&)>& dirExistsFn = nullptr);

std::vector<InstalledAppEntry> ListInstalledApps();
ScanReport ScanLeftoversForApp(const InstalledAppEntry& app, std::atomic<bool>& cancelFlag);
bool LaunchAppUninstallerAndWait(const InstalledAppEntry& app, const std::atomic<bool>& cancelFlag, std::wstring& outError);

std::string StartupMgrReportToJson(const StartupMgrReport& report);

} // namespace sysclean
