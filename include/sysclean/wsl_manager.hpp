#pragma once

#include "sysclean/space_diff.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace sysclean {

struct WslDistroInfo {
    std::wstring name;
    std::wstring guid;
    std::wstring basePath;
    std::wstring vhdxPath;
    uint32_t version = 2;
    uint32_t defaultUid = 0;
    bool isDefault = false;
    bool isRunning = false;
    uint64_t vhdxBytes = 0;
    uint64_t linuxTotalBytes = 0;
    uint64_t linuxUsedBytes = 0;
    uint64_t reclaimableVhdxBytes = 0;
};

struct IniSection {
    std::wstring name; // empty for top-level comments
    std::vector<std::wstring> rawLines;
};

// Comment- and unknown-key-preserving INI document
struct IniDocument {
    std::vector<IniSection> sections;

    static IniDocument Parse(const std::string& utf8Text);
    std::string Serialize(bool useCrLf) const;
    std::wstring GetValue(const std::wstring& section, const std::wstring& key, const std::wstring& fallback = L"") const;
    void SetValue(const std::wstring& section, const std::wstring& key, const std::wstring& value);
    void RemoveKey(const std::wstring& section, const std::wstring& key);
};

struct WslGlobalConfig {
    IniDocument raw;
    std::wstring filePath;
    std::wstring memory;             // e.g. "8GB"
    std::wstring processors;         // e.g. "8"
    std::wstring swap;               // e.g. "4GB"
    std::wstring autoMemoryReclaim;  // "", "gradual", "dropCache", "disabled"
    std::wstring networkingMode;     // "", "nat", "mirrored"
    bool sparseVhd = false;
    bool dnsTunneling = false;
    bool autoProxy = false;
    bool guiApplications = true;
};

struct WslDistroConf {
    IniDocument raw;
    bool bootSystemd = true;
    std::wstring bootCommand;
    bool interopEnabled = true;
    bool appendWindowsPath = true;
    bool automountEnabled = true;
    bool generateResolvConf = true;
};

enum class WslUnitScope : int {
    System = 0,
    User = 1
};

struct WslServiceInfo {
    std::wstring unitName;
    std::wstring enableState; // enabled / disabled / static / masked
    bool isRunning = false;
    bool isEnabled = false;
    bool recommendedDisable = false;
    double bootMillis = 0.0;
    std::wstring description;
    WslUnitScope scope = WslUnitScope::System;
    bool isUserCustom = false;
    std::wstring linuxUser;
    uint32_t linuxUid = 0;
    std::wstring unitFilePath;
    std::wstring execStart;
    std::wstring activeSubState;
    bool expanded = false;
};

enum class WslCleanKind : int {
    RemovePath = 0,
    JournalVacuum = 1,
    AptClean = 2,
    DockerPrune = 3
};

struct WslCleanItem {
    std::string ruleId;
    std::wstring category;
    std::wstring pathOrTarget;
    std::wstring detail;
    uint64_t sizeBytes = 0;
    WslCleanKind kind = WslCleanKind::RemovePath;
    bool selected = false;
    bool cleaned = false;
};

struct WslInfoReport {
    std::wstring scannedDistro;
    std::vector<WslDistroInfo> distros;
    WslGlobalConfig globalConfig;
    WslDistroConf distroConf;
    std::vector<WslServiceInfo> services;
    std::vector<std::wstring> extraBootEntries; // rc.local / @reboot cron
    std::vector<WslCleanItem> cleanItems;
    uint64_t dockerReclaimableBytes = 0;
};

struct WslCompactResult {
    bool success = false;
    uint64_t beforeBytes = 0;
    uint64_t afterBytes = 0;
    uint64_t reclaimedBytes = 0;
    std::wstring message;
};

std::vector<WslDistroInfo> ListWslDistros(bool probeLinuxDf = true);
bool RunWslCommandUtf8(
    const std::wstring& distroName,
    const std::string& shellCmd,
    std::string& outStdout,
    std::string& outStderr,
    const std::atomic<bool>& cancelFlag,
    uint32_t timeoutMs = 25000);

WslGlobalConfig LoadGlobalWslConfig();
bool SaveGlobalWslConfig(const WslGlobalConfig& cfg, std::wstring& outError);

WslDistroConf LoadDistroWslConf(const std::wstring& distroName, const std::atomic<bool>& cancelFlag);
bool SaveDistroWslConf(const std::wstring& distroName, const WslDistroConf& conf, std::wstring& outError);

std::wstring ExtractSystemdExecStartArgv(const std::wstring& rawExecStart);
std::vector<WslServiceInfo> ListWslStartupServices(
    const std::wstring& distroName,
    std::vector<std::wstring>& outExtraBoot,
    const std::atomic<bool>& cancelFlag);
bool SetWslServiceEnabled(
    const std::wstring& distroName,
    const WslServiceInfo& svc,
    bool enable,
    std::wstring& outError,
    const std::atomic<bool>* cancelFlag = nullptr);

std::vector<WslCleanItem> ScanWslGarbage(
    const std::wstring& distroName,
    uint64_t& outDockerReclaimable,
    const std::atomic<bool>& cancelFlag);
uint64_t CleanWslGarbage(
    const std::wstring& distroName,
    std::vector<WslCleanItem>& items,
    const std::atomic<bool>& cancelFlag,
    std::wstring& outNotes);

// GUI-only: runs sync + fstrim, wsl --shutdown, then native VirtDisk.dll CompactVirtualDisk!
WslCompactResult CompactWslVhdx(
    const WslDistroInfo& distro,
    const std::atomic<bool>& cancelFlag,
    std::function<void(const std::wstring& status)> onStatus = nullptr);

// Builds a SpaceSnapshot rooted at WSL://<Distro>/ using `du -B1 -x --max-depth=6 /` + large files >= 8MB
SpaceSnapshot CaptureWslSpaceSnapshot(
    const std::wstring& distroName,
    const SnapshotOptions& opts,
    std::atomic<bool>& cancelFlag,
    SpaceProgressCallback onProgress = nullptr);

WslInfoReport GatherWslInfoReport(const std::wstring& preferredDistro, std::atomic<bool>& cancelFlag);
std::string WslInfoReportToJson(const WslInfoReport& report);

} // namespace sysclean
